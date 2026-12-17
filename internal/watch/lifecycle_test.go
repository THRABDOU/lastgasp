package watch

import (
	"context"
	"sync"
	"testing"
	"time"

	"github.com/lanpus/lastgasp/internal/event"
)

var t0 = time.Date(2026, 12, 17, 10, 0, 0, 0, time.UTC)

func TestClassifyJumpDetectsSuspendFromBootClock(t *testing.T) {
	prev := ClockReading{Wall: t0, Mono: 10 * time.Second, Boot: 100 * time.Second, BootKnown: true}
	// One tick later by wall and monotonic clocks, but boot jumped an hour:
	// the machine was asleep for an hour.
	cur := ClockReading{Wall: t0.Add(time.Hour + time.Second), Mono: 11 * time.Second, Boot: 3701 * time.Second, BootKnown: true}

	j := ClassifyJump(prev, cur, 0)
	if j.Kind != JumpSuspend {
		t.Fatalf("jump kind = %q, want suspend (%+v)", j.Kind, j)
	}
	if j.Duration != time.Hour {
		t.Errorf("sleep duration = %v, want 1h", j.Duration)
	}
	if !j.From.Equal(t0) || !j.To.Equal(t0.Add(time.Hour+time.Second)) {
		t.Errorf("jump window = %v..%v", j.From, j.To)
	}
}

func TestClassifyJumpDistinguishesClockStepFromSuspend(t *testing.T) {
	prev := ClockReading{Wall: t0, Mono: 10 * time.Second, Boot: 100 * time.Second, BootKnown: true}
	// Wall clock stepped forward 30s (NTP), monotonic and boot advanced 1s.
	cur := ClockReading{Wall: t0.Add(31 * time.Second), Mono: 11 * time.Second, Boot: 101 * time.Second, BootKnown: true}

	j := ClassifyJump(prev, cur, 0)
	if j.Kind != JumpClockStep {
		t.Fatalf("jump kind = %q, want clock_step (%+v)", j.Kind, j)
	}
	if j.Duration != 30*time.Second {
		t.Errorf("step = %v, want 30s", j.Duration)
	}

	// Backward step.
	cur.Wall = t0.Add(-59 * time.Second)
	j = ClassifyJump(prev, cur, 0)
	if j.Kind != JumpClockStep || j.Duration != -60*time.Second {
		t.Errorf("backward step = %+v, want clock_step -60s", j)
	}
}

func TestClassifyJumpIgnoresNormalTick(t *testing.T) {
	prev := ClockReading{Wall: t0, Mono: 10 * time.Second, Boot: 100 * time.Second, BootKnown: true}
	cur := ClockReading{Wall: t0.Add(time.Second), Mono: 11 * time.Second, Boot: 101 * time.Second, BootKnown: true}
	if j := ClassifyJump(prev, cur, 0); j.Kind != JumpNone {
		t.Fatalf("normal tick reported as jump: %+v", j)
	}
	// Small jitter below threshold is not a jump either.
	cur = ClockReading{Wall: t0.Add(1500 * time.Millisecond), Mono: 11 * time.Second, Boot: 101 * time.Second, BootKnown: true}
	if j := ClassifyJump(prev, cur, 0); j.Kind != JumpNone {
		t.Fatalf("sub-threshold jitter reported as jump: %+v", j)
	}
}

func TestClassifyJumpWithoutBootClock(t *testing.T) {
	prev := ClockReading{Wall: t0, Mono: 10 * time.Second}
	cur := ClockReading{Wall: t0.Add(time.Hour + time.Second), Mono: 11 * time.Second}
	if j := ClassifyJump(prev, cur, 0); j.Kind != JumpSuspend || j.Duration != time.Hour {
		t.Fatalf("forward wall jump = %+v, want suspend 1h", j)
	}
	cur = ClockReading{Wall: t0.Add(-time.Minute + time.Second), Mono: 11 * time.Second}
	if j := ClassifyJump(prev, cur, 0); j.Kind != JumpClockStep {
		t.Fatalf("backward wall jump = %+v, want clock_step", j)
	}
}

func TestRunLifecycleEmitsSuspendAndResume(t *testing.T) {
	readings := []ClockReading{
		{Wall: t0, Mono: 10 * time.Second, Boot: 100 * time.Second, BootKnown: true},
		{Wall: t0.Add(time.Second), Mono: 11 * time.Second, Boot: 101 * time.Second, BootKnown: true},
		// The machine slept two hours: boot and wall jumped, monotonic did not.
		{Wall: t0.Add(2*time.Hour + 2*time.Second), Mono: 12 * time.Second, Boot: 7302 * time.Second, BootKnown: true},
		{Wall: t0.Add(2*time.Hour + 3*time.Second), Mono: 13 * time.Second, Boot: 7303 * time.Second, BootKnown: true},
	}
	var mu sync.Mutex
	idx := 0
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	var got []event.Event
	opts := LifecycleOptions{
		Interval: 5 * time.Millisecond,
		Read: func() ClockReading {
			mu.Lock()
			defer mu.Unlock()
			r := readings[idx]
			if idx < len(readings)-1 {
				idx++
			}
			return r
		},
	}
	done := make(chan struct{})
	go func() {
		RunLifecycle(ctx, opts, func(e event.Event) {
			mu.Lock()
			got = append(got, e)
			n := len(got)
			mu.Unlock()
			if n >= 2 {
				cancel()
			}
		})
		close(done)
	}()
	select {
	case <-done:
	case <-time.After(5 * time.Second):
		t.Fatal("RunLifecycle did not stop")
	}

	mu.Lock()
	defer mu.Unlock()
	if len(got) != 2 {
		t.Fatalf("events = %d (%+v), want suspend then resume", len(got), got)
	}
	if got[0].Kind != event.KindSuspend || got[1].Kind != event.KindResume {
		t.Fatalf("kinds = %q, %q; want suspend, resume", got[0].Kind, got[1].Kind)
	}
	if got[0].Layer != event.LayerSystem || got[1].Layer != event.LayerSystem {
		t.Errorf("layers = %v, %v; want system", got[0].Layer, got[1].Layer)
	}
	// The suspend gap is boot-minus-monotonic (2h), not the wall delta.
	if gap := got[0].Float("gap_s"); gap != 7200 {
		t.Errorf("gap_s = %v, want 7200", gap)
	}
}

func TestEmitJumpClockStep(t *testing.T) {
	var got []event.Event
	EmitJump(Jump{Kind: JumpClockStep, Duration: -5 * time.Second, From: t0, To: t0.Add(-5 * time.Second)},
		func(e event.Event) { got = append(got, e) })
	if len(got) != 1 {
		t.Fatalf("events = %d, want 1", len(got))
	}
	e := got[0]
	if e.Kind != event.KindClockStep || e.Layer != event.LayerSystem {
		t.Errorf("event = %v %v, want system clock.step", e.Layer, e.Kind)
	}
	if e.Str("direction") != "backward" || e.Float("delta_s") != -5 {
		t.Errorf("data = %+v", e.Data)
	}
}
