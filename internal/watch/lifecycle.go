package watch

import (
	"context"
	"time"

	"github.com/lanpus/lastgasp/internal/event"
)

// JumpKind classifies a discontinuity between two clock readings.
type JumpKind string

const (
	JumpNone      JumpKind = ""
	JumpSuspend   JumpKind = "suspend"
	JumpClockStep JumpKind = "clock_step"
)

// ClockReading is three clocks read at (nearly) the same instant:
//
//   - Wall: civil time, which jumps on suspend and on NTP steps.
//   - Mono: a suspend-pausing monotonic clock (Go's time.Sub on Linux uses
//     CLOCK_MONOTONIC, which stops while the machine sleeps).
//   - Boot: a suspend-including monotonic clock (CLOCK_BOOTTIME). BootKnown is
//     false on platforms without one.
//
// Comparing them separates "the machine slept" from "the wall clock was
// stepped": both make Wall jump ahead of Mono, but only sleep makes Boot jump
// ahead of Mono.
type ClockReading struct {
	Wall      time.Time
	Mono      time.Duration
	Boot      time.Duration
	BootKnown bool
}

// Jump describes a detected discontinuity. From and To are wall times.
type Jump struct {
	Kind     JumpKind
	Duration time.Duration // suspend: time asleep; clock step: signed wall jump
	From     time.Time
	To       time.Time
}

// ClassifyJump compares two clock readings taken at least one tick apart.
// Threshold is the smallest discrepancy that counts as a discontinuity;
// values <= 0 use 2 seconds.
func ClassifyJump(prev, cur ClockReading, threshold time.Duration) Jump {
	if threshold <= 0 {
		threshold = 2 * time.Second
	}
	wall := cur.Wall.Sub(prev.Wall)
	mono := cur.Mono - prev.Mono

	if cur.BootKnown && prev.BootKnown {
		boot := cur.Boot - prev.Boot
		if asleep := boot - mono; asleep > threshold {
			return Jump{Kind: JumpSuspend, Duration: asleep, From: prev.Wall, To: cur.Wall}
		}
		if step := wall - mono; step > threshold || step < -threshold {
			return Jump{Kind: JumpClockStep, Duration: step, From: prev.Wall, To: cur.Wall}
		}
		return Jump{}
	}

	// No boot clock: a forward gap between wall and monotonic time is most
	// often a laptop lid, so call it sleep. A backward jump can only be a wall
	// clock step.
	if step := wall - mono; step > threshold {
		return Jump{Kind: JumpSuspend, Duration: step, From: prev.Wall, To: cur.Wall}
	} else if step < -threshold {
		return Jump{Kind: JumpClockStep, Duration: step, From: prev.Wall, To: cur.Wall}
	}
	return Jump{}
}

// LifecycleOptions configures RunLifecycle. Zero values pick defaults.
type LifecycleOptions struct {
	Interval  time.Duration       // sampling period (default 1s)
	Threshold time.Duration       // jump threshold (default 2s)
	Now       func() time.Time    // wall clock (default time.Now)
	Read      func() ClockReading // full override, for tests
}

// WatchLifecycle samples the clocks every second and emits system.suspend +
// system.resume or clock.step events onto the bus, forever or until ctx ends.
func WatchLifecycle(ctx context.Context, emit func(event.Event)) {
	RunLifecycle(ctx, LifecycleOptions{}, emit)
}

// RunLifecycle is WatchLifecycle with explicit options.
func RunLifecycle(ctx context.Context, opts LifecycleOptions, emit func(event.Event)) {
	if opts.Interval <= 0 {
		opts.Interval = time.Second
	}
	if opts.Threshold <= 0 {
		opts.Threshold = 2 * time.Second
	}
	read := opts.Read
	if read == nil {
		now := opts.Now
		if now == nil {
			now = time.Now
		}
		start := now()
		read = func() ClockReading {
			w := now()
			r := ClockReading{Wall: w, Mono: awakeDuration(w.Sub(start))}
			if boot, ok := bootDuration(); ok {
				r.Boot, r.BootKnown = boot, true
			}
			return r
		}
	}

	t := time.NewTicker(opts.Interval)
	defer t.Stop()
	prev := read()
	for {
		select {
		case <-ctx.Done():
			return
		case <-t.C:
			cur := read()
			if j := ClassifyJump(prev, cur, opts.Threshold); j.Kind != JumpNone {
				EmitJump(j, emit)
			}
			prev = cur
		}
	}
}

// EmitJump turns a jump into the events the daemon and timeline understand.
// Times are carried as Unix milliseconds so they survive JSON unchanged.
func EmitJump(j Jump, emit func(event.Event)) {
	if emit == nil || j.Kind == JumpNone {
		return
	}
	switch j.Kind {
	case JumpSuspend:
		data := map[string]any{
			"from_ms": j.From.UnixMilli(),
			"to_ms":   j.To.UnixMilli(),
			"gap_s":   j.Duration.Seconds(),
		}
		emit(event.New(j.From, "", event.LayerSystem, event.KindSuspend, data))
		resume := map[string]any{
			"from_ms": j.From.UnixMilli(),
			"to_ms":   j.To.UnixMilli(),
			"gap_s":   j.Duration.Seconds(),
		}
		emit(event.New(j.To, "", event.LayerSystem, event.KindResume, resume))
	case JumpClockStep:
		dir := "forward"
		if j.Duration < 0 {
			dir = "backward"
		}
		emit(event.New(j.To, "", event.LayerSystem, event.KindClockStep, map[string]any{
			"delta_s":   j.Duration.Seconds(),
			"direction": dir,
		}))
	}
}
