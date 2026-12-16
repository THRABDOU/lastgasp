package event

import (
	"context"
	"sync"
	"time"
)

// Clock is the only way the rest of the codebase is allowed to ask for time.
// Suspend, reboot and NTP jumps are the classic source of phantom outages, so
// time is injectable and every timestamped decision goes through here.
type Clock interface {
	Now() time.Time
	Sleep(ctx context.Context, d time.Duration) error
}

// Real is the wall clock of the machine. time.Now carries a monotonic reading,
// which is what the detector uses for durations; wall time is for display.
type Real struct{}

// Now returns the current local time with a monotonic reading attached.
func (Real) Now() time.Time { return time.Now() }

// Sleep waits for d or returns early when ctx is done.
func (Real) Sleep(ctx context.Context, d time.Duration) error {
	if d <= 0 {
		return ctx.Err()
	}
	t := time.NewTimer(d)
	defer t.Stop()
	select {
	case <-ctx.Done():
		return ctx.Err()
	case <-t.C:
		return nil
	}
}

// Fake is a manually driven clock for tests and replay. It never moves on its
// own: advance it with Advance or Set.
type Fake struct {
	mu sync.Mutex
	t  time.Time
}

// NewFake returns a fake clock frozen at t (UTC).
func NewFake(t time.Time) *Fake {
	return &Fake{t: t.UTC()}
}

// Now returns the frozen time.
func (f *Fake) Now() time.Time {
	f.mu.Lock()
	defer f.mu.Unlock()
	return f.t
}

// Sleep is a no-op that only honours cancellation. Tests that need waiting
// drive the fake clock themselves instead of sleeping in real time.
func (f *Fake) Sleep(ctx context.Context, _ time.Duration) error {
	return ctx.Err()
}

// Advance moves the clock forward by d.
func (f *Fake) Advance(d time.Duration) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.t = f.t.Add(d)
}

// Set moves the clock to t, simulating an NTP step or a suspend gap.
func (f *Fake) Set(t time.Time) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.t = t.UTC()
}
