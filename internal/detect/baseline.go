package detect

import (
	"math"
	"sort"
	"strings"

	"github.com/lanpus/lastgasp/internal/event"
)

// baselineConfig holds the cold-start and degradation thresholds. All of them
// are relative to the network's own rolling baseline; none is an absolute
// latency, so a slow satellite link and a fast fibre link are judged the same
// way.
type baselineConfig struct {
	ColdStart     int     // samples needed before any degradation verdict
	RingSize      int     // rolling baseline length
	LatencyRecent int     // recent samples used for the latency median
	MinRecentOK   int     // OK samples needed in the recent window
	LatencyFactor float64 // recent median latency must exceed p95 by this factor
	LossRecent    int     // recent samples used for the loss rate
	LossMinFails  int     // minimum failures in the recent window
	LossMargin    float64 // recent loss must exceed baseline loss by this much
	LossFloor     float64 // and exceed this absolute floor
}

func (c baselineConfig) withDefaults() baselineConfig {
	if c.ColdStart <= 0 {
		c.ColdStart = 30
	}
	if c.RingSize <= 0 {
		c.RingSize = 512
	}
	if c.LatencyRecent <= 0 {
		c.LatencyRecent = 10
	}
	if c.MinRecentOK <= 0 {
		c.MinRecentOK = 5
	}
	if c.LatencyFactor <= 0 {
		c.LatencyFactor = 3
	}
	if c.LossRecent <= 0 {
		c.LossRecent = 20
	}
	if c.LossMinFails <= 0 {
		c.LossMinFails = 6
	}
	if c.LossMargin <= 0 {
		c.LossMargin = 0.2
	}
	if c.LossFloor <= 0 {
		c.LossFloor = 0.25
	}
	return c
}

type probeSample struct {
	ok bool
	ms float64
}

// baseline is one network's rolling history for one layer and role. It is
// keyed by the gateway MAC (falling back to interface + gateway IP while ARP
// is unresolved), so home, work and a phone hotspot never share numbers.
//
// The baseline is a ratchet: it only learns while the network behaves normally.
// A sustained degradation therefore stays flagged instead of quietly becoming
// the new normal.
type baseline struct {
	ring   []probeSample // the learned normal: last RingSize samples
	recent []probeSample // the recent window: every sample, healthy or not
}

// observe records one sample and reports whether the network now looks
// degraded relative to what it learned.
func (b *baseline) observe(s probeSample, cfg baselineConfig) bool {
	b.recent = append(b.recent, s)
	if len(b.recent) > cfg.LossRecent {
		b.recent = b.recent[len(b.recent)-cfg.LossRecent:]
	}
	if len(b.ring) < cfg.ColdStart {
		// Cold start: learn quietly, report nothing.
		b.learn(s, cfg)
		return false
	}
	bad := b.degraded(cfg)
	if !bad {
		b.learn(s, cfg)
	}
	return bad
}

// learn folds a normal sample into the baseline.
func (b *baseline) learn(s probeSample, cfg baselineConfig) {
	if s.ok && len(b.ring) >= cfg.ColdStart {
		// Do not learn an outlier. A network that suddenly gets slower must
		// not raise its own baseline until the slowdown is over, or the
		// degradation would quietly become the new normal.
		_, p95, _, _ := b.stats()
		if p95 > 0 && s.ms > p95*cfg.LatencyFactor {
			return
		}
	}
	b.ring = append(b.ring, s)
	if len(b.ring) > cfg.RingSize {
		b.ring = b.ring[len(b.ring)-cfg.RingSize:]
	}
}

// resetRecent forgets the recent window but keeps what was learned, so a
// resume does not immediately look like a degradation.
func (b *baseline) resetRecent() { b.recent = nil }

func (b *baseline) ready(cfg baselineConfig) bool { return len(b.ring) >= cfg.ColdStart }

// stats returns baseline p50/p95 of successful latencies and the loss rate.
func (b *baseline) stats() (p50, p95, loss float64, okCount int) {
	lats := make([]float64, 0, len(b.ring))
	fails := 0
	for _, s := range b.ring {
		if s.ok {
			lats = append(lats, s.ms)
		} else {
			fails++
		}
	}
	okCount = len(lats)
	if len(b.ring) > 0 {
		loss = float64(fails) / float64(len(b.ring))
	}
	if okCount == 0 {
		return 0, 0, loss, 0
	}
	sort.Float64s(lats)
	return percentile(lats, 50), percentile(lats, 95), loss, okCount
}

func percentile(sorted []float64, p float64) float64 {
	if len(sorted) == 0 {
		return 0
	}
	idx := int(math.Ceil(p/100*float64(len(sorted)))) - 1
	if idx < 0 {
		idx = 0
	}
	if idx >= len(sorted) {
		idx = len(sorted) - 1
	}
	return sorted[idx]
}

// degraded reports whether recent behaviour is far above this baseline. The
// cold-start policy means nothing is reported until enough samples exist, so a
// first connection to a new network never looks like degradation.
func (b *baseline) degraded(cfg baselineConfig) bool {
	if !b.ready(cfg) {
		return false
	}
	p50, p95, baseLoss, baseOK := b.stats()
	if baseOK < cfg.MinRecentOK {
		return false
	}

	// Latency: the median of the last few successful probes is several times
	// the normal p95 for this network.
	if p95 > 0 {
		recent := b.recent
		if len(recent) > cfg.LatencyRecent {
			recent = recent[len(recent)-cfg.LatencyRecent:]
		}
		okLats := make([]float64, 0, len(recent))
		for _, s := range recent {
			if s.ok {
				okLats = append(okLats, s.ms)
			}
		}
		if len(okLats) >= cfg.MinRecentOK {
			sort.Float64s(okLats)
			med := percentile(okLats, 50)
			if med > p95*cfg.LatencyFactor && med > p50 {
				return true
			}
		}
	}

	// Loss: the recent failure rate is clearly above the network's own normal
	// loss, using a longer window than the 3-of-5 incident trigger so loss
	// that is too sparse for an outage is still called degraded.
	if len(b.recent) >= cfg.LossRecent {
		recentFails := 0
		for _, s := range b.recent {
			if !s.ok {
				recentFails++
			}
		}
		recentLoss := float64(recentFails) / float64(len(b.recent))
		if recentFails >= cfg.LossMinFails && recentLoss >= cfg.LossFloor && recentLoss > baseLoss+cfg.LossMargin {
			return true
		}
	}
	return false
}

// baselineKey returns the storage key for one network, layer and role.
func baselineKey(network string, layer event.Layer, role string) string {
	return network + "|" + layer.String() + "|" + role
}

// baselineNetwork derives the identity that baselines are grouped by from the
// latest state: the gateway MAC when known, otherwise the interface and
// gateway address so an ARP-unresolved network still has its own bucket.
func baselineNetwork(iface, gwIP, gwMAC string) string {
	if mac := strings.ToLower(strings.TrimSpace(gwMAC)); mac != "" {
		return "mac:" + mac
	}
	if gwIP != "" || iface != "" {
		return "if:" + iface + "|" + gwIP
	}
	return ""
}
