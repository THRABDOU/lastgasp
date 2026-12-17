// Package schedule runs probes at per-layer intervals without ever letting a
// broken network turn into a probe storm.
//
// Each layer gets its own loop: a jittered wait, a global budget check, then one
// probe. Consecutive failures back off exponentially up to a ceiling; one
// success resets the layer to its base interval. Phase 3 can shorten intervals
// (fast mode while an incident is suspected) without touching the loops.
package schedule

import (
	"context"
	"math/rand"
	"sync"
	"time"

	"github.com/lanpus/lastgasp/internal/event"
)

// Plan is one layer's probing rhythm.
type Plan struct {
	Interval    time.Duration // base interval between probes
	MaxInterval time.Duration // ceiling for failure backoff (default 8×Interval)
	Jitter      float64       // 0..1, fraction of the interval added/subtracted
	Backoff     float64       // >1 multiplies the interval after a failure (default 2)
}

func (p Plan) withDefaults() Plan {
	if p.Interval <= 0 {
		p.Interval = 5 * time.Second
	}
	if p.Backoff < 1 {
		p.Backoff = 2
	}
	if p.MaxInterval <= 0 {
		p.MaxInterval = p.Interval * 8
	}
	if p.MaxInterval < p.Interval {
		p.MaxInterval = p.Interval
	}
	if p.Jitter < 0 {
		p.Jitter = 0
	}
	if p.Jitter > 1 {
		p.Jitter = 1
	}
	return p
}

// Job is one layer's probe. Probe reports whether the layer looked healthy;
// false triggers backoff.
type Job struct {
	Layer event.Layer
	Plan  Plan
	Probe func(ctx context.Context) bool
}

// Budget is a token bucket shared by every layer. It exists so a pathological
// network (or a bug) cannot generate unbounded probe traffic.
type Budget struct {
	mu       sync.Mutex
	capacity float64
	tokens   float64
	perSec   float64
	last     time.Time
	now      func() time.Time
	taken    uint64
	refused  uint64
}

// NewBudget allows perMinute probes on average, with a burst of the same size.
// A value <= 0 means unlimited.
func NewBudget(perMinute int, now func() time.Time) *Budget {
	if now == nil {
		now = time.Now
	}
	b := &Budget{now: now, last: now()}
	if perMinute > 0 {
		b.capacity = float64(perMinute)
		b.tokens = float64(perMinute)
		b.perSec = float64(perMinute) / 60
	}
	return b
}

// Take consumes one token. It returns true when unlimited or a token was
// available.
func (b *Budget) Take() bool {
	if b == nil || b.capacity == 0 {
		return true
	}
	b.mu.Lock()
	defer b.mu.Unlock()
	now := b.now()
	if elapsed := now.Sub(b.last); elapsed > 0 {
		b.tokens += elapsed.Seconds() * b.perSec
		if b.tokens > b.capacity {
			b.tokens = b.capacity
		}
		b.last = now
	}
	if b.tokens < 1 {
		b.refused++
		return false
	}
	b.tokens--
	b.taken++
	return true
}

// Counters reports tokens consumed and cycles refused by the budget.
func (b *Budget) Counters() (taken, refused uint64) {
	if b == nil {
		return 0, 0
	}
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.taken, b.refused
}

// Config wires a Scheduler. The zero value is not runnable: Jobs are required.
type Config struct {
	Jobs            []Job
	BudgetPerMinute int
	Rand            *rand.Rand
	Now             func() time.Time
	Sleep           func(ctx context.Context, d time.Duration) error
}

// Scheduler runs the jobs until the context is done.
type Scheduler struct {
	jobs   []Job
	budget *Budget
	mu     sync.Mutex
	rand   *rand.Rand
	now    func() time.Time
	sleep  func(ctx context.Context, d time.Duration) error

	// speedup is the adaptive fast-mode factor: 0/1 means the normal cadence,
	// 2 halves every interval. gen increments on ResetBackoff so running loops
	// notice without a restart.
	speedup float64
	gen     uint64
}

// New builds a scheduler, applying plan defaults and the shared budget.
func New(cfg Config) *Scheduler {
	if cfg.Now == nil {
		cfg.Now = time.Now
	}
	if cfg.Sleep == nil {
		cfg.Sleep = func(ctx context.Context, d time.Duration) error {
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
	}
	if cfg.Rand == nil {
		cfg.Rand = rand.New(rand.NewSource(time.Now().UnixNano()))
	}
	jobs := make([]Job, len(cfg.Jobs))
	for i, j := range cfg.Jobs {
		j.Plan = j.Plan.withDefaults()
		jobs[i] = j
	}
	return &Scheduler{
		jobs:   jobs,
		budget: NewBudget(cfg.BudgetPerMinute, cfg.Now),
		rand:   cfg.Rand,
		now:    cfg.Now,
		sleep:  cfg.Sleep,
	}
}

// Run starts one loop per job and blocks until ctx is done.
func (s *Scheduler) Run(ctx context.Context) {
	var wg sync.WaitGroup
	for _, job := range s.jobs {
		job := job
		if job.Probe == nil {
			continue
		}
		wg.Add(1)
		go func() {
			defer wg.Done()
			s.runJob(ctx, job)
		}()
	}
	wg.Wait()
}

// SetSpeedup enables adaptive fast mode: every layer's sleep is divided by
// factor (for example 2 during a suspected incident). A factor <= 1 restores
// the normal cadence. It is the Phase 3 hook — the detector can call it
// without touching the loops.
func (s *Scheduler) SetSpeedup(factor float64) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if factor <= 1 {
		s.speedup = 1
		return
	}
	if factor > 100 {
		factor = 100
	}
	s.speedup = factor
}

// Speedup returns the active fast-mode factor (1 when normal).
func (s *Scheduler) Speedup() float64 {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.speedup <= 1 {
		return 1
	}
	return s.speedup
}

// ResetBackoff returns every job to its base interval on its next cycle. The
// daemon calls it after a suspend/resume or clock change, where old failures
// say nothing about the new state.
func (s *Scheduler) ResetBackoff() {
	s.mu.Lock()
	s.gen++
	s.mu.Unlock()
}

func (s *Scheduler) generation() uint64 {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.gen
}

// fastScale returns how much to shorten a sleep under fast mode.
func (s *Scheduler) fastScale() float64 {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.speedup <= 1 {
		return 1
	}
	return s.speedup
}

func (s *Scheduler) runJob(ctx context.Context, job Job) {
	p := job.Plan
	interval := p.Interval
	gen := s.generation()
	for {
		wait := interval
		if scale := s.fastScale(); scale > 1 {
			wait = time.Duration(float64(wait) / scale)
			if wait < 10*time.Millisecond {
				wait = 10 * time.Millisecond
			}
		}
		if err := s.sleep(ctx, s.jittered(p, wait)); err != nil {
			return
		}
		if s.generation() != gen {
			gen = s.generation()
			interval = p.Interval
		}
		if !s.budget.Take() {
			continue
		}
		healthy := job.Probe(ctx)
		if ctx.Err() != nil {
			return
		}
		if s.generation() != gen {
			// A reset landed while the probe was in flight: forget the
			// failure streak and start again from the base interval.
			gen = s.generation()
			interval = p.Interval
			continue
		}
		if healthy {
			interval = p.Interval
			continue
		}
		next := time.Duration(float64(interval) * p.Backoff)
		if next > p.MaxInterval {
			next = p.MaxInterval
		}
		if next < p.Interval {
			next = p.Interval
		}
		interval = next
	}
}

// jittered applies ±Jitter to the interval. The random source is shared, so it
// is guarded; jitter is not on any hot path.
func (s *Scheduler) jittered(p Plan, d time.Duration) time.Duration {
	if p.Jitter <= 0 {
		return d
	}
	s.mu.Lock()
	r := s.rand.Float64()
	s.mu.Unlock()
	factor := 1 + p.Jitter*(2*r-1)
	out := time.Duration(float64(d) * factor)
	if out <= 0 {
		return time.Millisecond
	}
	return out
}

// BudgetCounters exposes the shared budget for status output.
func (s *Scheduler) BudgetCounters() (taken, refused uint64) {
	return s.budget.Counters()
}
