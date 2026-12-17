package stats

import (
	"testing"
	"time"
)

func TestReadReportsProcessFacts(t *testing.T) {
	now := time.Date(2026, 12, 17, 10, 0, 0, 0, time.UTC)
	r := New(func() time.Time { return now })
	now = now.Add(90 * time.Second)

	s := r.Read()
	if s.UptimeS != 90 {
		t.Errorf("uptime = %v, want 90", s.UptimeS)
	}
	if s.Goroutines < 1 {
		t.Errorf("goroutines = %d", s.Goroutines)
	}
	if s.RSSBytes == 0 {
		t.Error("RSS is zero; the platform reader did not work")
	}
	if s.CPUSeconds < 0 {
		t.Errorf("cpu seconds = %v", s.CPUSeconds)
	}
	if s.At != now.UTC() {
		t.Errorf("at = %v, want %v", s.At, now.UTC())
	}
}

func TestCPUIsCumulative(t *testing.T) {
	r := New(nil)
	a := r.Read().CPUSeconds
	// Burn a little CPU so the counter has a chance to move.
	x := 0
	for i := 0; i < 2_000_000; i++ {
		x += i
	}
	_ = x
	b := r.Read().CPUSeconds
	if b < a {
		t.Fatalf("CPU counter went backwards: %v then %v", a, b)
	}
}
