package schedule

import (
	"context"
	"math/rand"
	"sync"
	"testing"
	"time"

	"github.com/lanpus/lastgasp/internal/event"
)

// recorder captures the sleep durations a job asked for and lets the test stop
// the loop after a fixed number of probes.
type recorder struct {
	mu     sync.Mutex
	sleeps []time.Duration
	now    time.Time
}

func (r *recorder) sleep(_ context.Context, d time.Duration) error {
	r.mu.Lock()
	r.sleeps = append(r.sleeps, d)
	r.now = r.now.Add(d)
	r.mu.Unlock()
	return nil
}

func (r *recorder) durations() []time.Duration {
	r.mu.Lock()
	defer r.mu.Unlock()
	return append([]time.Duration{}, r.sleeps...)
}

func runJobN(t *testing.T, plan Plan, outcomes []bool) []time.Duration {
	t.Helper()
	rec := &recorder{now: time.Date(2026, 12, 17, 10, 0, 0, 0, time.UTC)}
	var (
		mu    sync.Mutex
		calls int
	)
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	job := Job{
		Layer: event.LayerInternet,
		Plan:  plan,
		Probe: func(context.Context) bool {
			mu.Lock()
			defer mu.Unlock()
			ok := true
			if calls < len(outcomes) {
				ok = outcomes[calls]
			}
			calls++
			if calls >= len(outcomes) {
				cancel()
			}
			return ok
		},
	}
	s := New(Config{
		Jobs: []Job{job},
		Rand: rand.New(rand.NewSource(1)),
		Now:  func() time.Time { return rec.now },
		Sleep: func(ctx context.Context, d time.Duration) error {
			select {
			case <-ctx.Done():
				return ctx.Err()
			default:
			}
			return rec.sleep(ctx, d)
		},
	})
	done := make(chan struct{})
	go func() { s.Run(ctx); close(done) }()
	select {
	case <-done:
	case <-time.After(2 * time.Second):
		t.Fatal("scheduler did not stop after cancellation")
	}
	return rec.durations()
}

func TestBackoffGrowsAndCaps(t *testing.T) {
	got := runJobN(t, Plan{Interval: time.Second, Backoff: 2, MaxInterval: 4 * time.Second},
		[]bool{false, false, false, false})
	want := []time.Duration{time.Second, 2 * time.Second, 4 * time.Second, 4 * time.Second}
	if len(got) != len(want) {
		t.Fatalf("sleeps = %v, want %v", got, want)
	}
	for i := range want {
		if got[i] != want[i] {
			t.Errorf("sleep %d = %v, want %v (all: %v)", i, got[i], want[i], got)
		}
	}
}

func TestSuccessResetsBackoff(t *testing.T) {
	got := runJobN(t, Plan{Interval: time.Second, Backoff: 2, MaxInterval: 8 * time.Second},
		[]bool{false, false, true, false})
	want := []time.Duration{time.Second, 2 * time.Second, 4 * time.Second, time.Second}
	if len(got) != len(want) {
		t.Fatalf("sleeps = %v, want %v", got, want)
	}
	for i := range want {
		if got[i] != want[i] {
			t.Errorf("sleep %d = %v, want %v (all: %v)", i, got[i], want[i], got)
		}
	}
}

func TestJitterStaysInBounds(t *testing.T) {
	rec := &recorder{now: time.Date(2026, 12, 17, 10, 0, 0, 0, time.UTC)}
	ctx, cancel := context.WithCancel(context.Background())
	var calls int
	s := New(Config{
		Jobs: []Job{{
			Layer: event.LayerDNS,
			Plan:  Plan{Interval: time.Second, Jitter: 0.5},
			Probe: func(context.Context) bool {
				calls++
				if calls >= 100 {
					cancel()
				}
				return true
			},
		}},
		Rand:  rand.New(rand.NewSource(7)),
		Now:   func() time.Time { return rec.now },
		Sleep: rec.sleep,
	})
	done := make(chan struct{})
	go func() { s.Run(ctx); close(done) }()
	<-done
	cancel()

	sleeps := rec.durations()
	if len(sleeps) < 50 {
		t.Fatalf("only %d sleeps recorded", len(sleeps))
	}
	distinct := map[time.Duration]bool{}
	for _, d := range sleeps {
		if d < 500*time.Millisecond || d > 1500*time.Millisecond {
			t.Fatalf("jittered sleep %v outside [0.5s, 1.5s]", d)
		}
		distinct[d] = true
	}
	if len(distinct) < 2 {
		t.Error("jitter produced no variation")
	}
}

func TestBudgetRefillsOverTime(t *testing.T) {
	now := time.Date(2026, 12, 17, 10, 0, 0, 0, time.UTC)
	b := NewBudget(2, func() time.Time { return now })

	if !b.Take() || !b.Take() {
		t.Fatal("initial burst of two tokens refused")
	}
	if b.Take() {
		t.Fatal("third immediate token should be refused")
	}
	now = now.Add(30 * time.Second) // half a minute at 2/min = one token
	if !b.Take() {
		t.Fatal("refilled token refused")
	}
	if b.Take() {
		t.Fatal("budget let through more than it had")
	}
	taken, refused := b.Counters()
	if taken != 3 || refused != 2 {
		t.Errorf("counters = %d taken, %d refused", taken, refused)
	}
}

func TestUnlimitedBudget(t *testing.T) {
	b := NewBudget(0, nil)
	for i := 0; i < 1000; i++ {
		if !b.Take() {
			t.Fatal("unlimited budget refused a token")
		}
	}
}

func TestSchedulerStopsOnCancel(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	s := New(Config{
		Jobs: []Job{{
			Layer: event.LayerGateway,
			Plan:  Plan{Interval: time.Hour},
			Probe: func(context.Context) bool { return true },
		}},
	})
	done := make(chan struct{})
	go func() { s.Run(ctx); close(done) }()
	select {
	case <-done:
	case <-time.After(time.Second):
		t.Fatal("Run ignored a cancelled context")
	}
}

func TestFastModeShortensSleeps(t *testing.T) {
	p := Plan{Interval: 2 * time.Second, Backoff: 2}
	if got := p.withDefaults(); got.Interval != 2*time.Second {
		t.Fatalf("interval = %v", got.Interval)
	}
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	rec := &recorder{now: time.Date(2026, 12, 17, 10, 0, 0, 0, time.UTC)}
	var s *Scheduler
	calls := 0
	s = New(Config{
		Jobs: []Job{{
			Layer: event.LayerInternet,
			Plan:  p,
			Probe: func(context.Context) bool {
				calls++
				if calls >= 3 {
					cancel()
				}
				return true
			},
		}},
		Now: func() time.Time { return rec.now },
		Sleep: func(ctx context.Context, d time.Duration) error {
			if err := ctx.Err(); err != nil {
				return err
			}
			return rec.sleep(ctx, d)
		},
	})
	s.SetSpeedup(2)
	if s.Speedup() != 2 {
		t.Fatalf("speedup = %v", s.Speedup())
	}
	s.Run(ctx)
	sleeps := rec.durations()
	if len(sleeps) != 3 {
		t.Fatalf("sleeps = %v, want 3", sleeps)
	}
	for i, d := range sleeps {
		if d != time.Second {
			t.Errorf("sleep %d = %v, want 1s under 2x fast mode", i, d)
		}
	}
	s.SetSpeedup(1)
	if s.Speedup() != 1 {
		t.Errorf("speedup after restore = %v, want 1", s.Speedup())
	}
}

// TestResetBackoffReturnsToBaseInterval checks that a reset discards the
// failure streak: the next wait is the base interval, not the backed-off one.
func TestResetBackoffReturnsToBaseInterval(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	rec := &recorder{now: time.Date(2026, 12, 17, 10, 0, 0, 0, time.UTC)}
	var s *Scheduler
	calls := 0
	s = New(Config{
		Jobs: []Job{{
			Layer: event.LayerGateway,
			Plan:  Plan{Interval: time.Second, Backoff: 2, MaxInterval: 8 * time.Second},
			Probe: func(context.Context) bool {
				calls++
				switch calls {
				case 3:
					s.ResetBackoff() // e.g. resume after suspend
				case 4:
					cancel()
				}
				return false
			},
		}},
		Now: func() time.Time { return rec.now },
		Sleep: func(ctx context.Context, d time.Duration) error {
			if err := ctx.Err(); err != nil {
				return err
			}
			return rec.sleep(ctx, d)
		},
	})
	s.Run(ctx)
	// Calls 1-3 fail without jitter: sleeps 1s, 2s, 4s. The reset on call 3
	// wipes that backoff, so the fourth sleep is the base interval again.
	got := rec.durations()
	want := []time.Duration{time.Second, 2 * time.Second, 4 * time.Second, time.Second}
	if len(got) != len(want) {
		t.Fatalf("sleeps = %v, want %v", got, want)
	}
	for i := range want {
		if got[i] != want[i] {
			t.Errorf("sleep %d = %v, want %v", i, got[i], want[i])
		}
	}
}

func TestZeroPlanGetsSafeDefaults(t *testing.T) {
	p := Plan{}.withDefaults()
	if p.Interval <= 0 || p.MaxInterval < p.Interval || p.Backoff < 1 {
		t.Fatalf("defaults = %+v", p)
	}
}
