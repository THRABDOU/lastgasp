package capture

import (
	"fmt"
	"time"
)

// FreezeConfig bounds one incident's capture window.
type FreezeConfig struct {
	// Before is how much history before the first failure is kept.
	// Default 2 minutes.
	Before time.Duration
	// After is how much of the recovery is kept. Default 2 minutes.
	After time.Duration
	// MaxBytes caps the size of one frozen window. A long incident keeps its
	// head and its tail and records what was cut in between. Default 16 MiB.
	MaxBytes int64
}

func (c FreezeConfig) withDefaults() FreezeConfig {
	if c.Before <= 0 {
		c.Before = 2 * time.Minute
	}
	if c.After <= 0 {
		c.After = 2 * time.Minute
	}
	if c.MaxBytes <= 0 {
		c.MaxBytes = 16 << 20
	}
	return c
}

// Freeze is one incident's capture window, taken out of the ring.
//
// The window runs from two minutes before the first failure to two minutes
// after the recovery, so the packets that led up to the fault and the packets
// that show it ended are both there. A window that grew too big keeps its head
// and its tail and says what was cut: a truncated capture that says so is
// better than a huge one nobody can open.
type Freeze struct {
	// From and To are the bounds of the window that was asked for.
	From, To time.Time
	// Packets are the kept packets, oldest first.
	Packets []Packet
	// Bytes is the size of the kept packets.
	Bytes int
	// TotalPackets and TotalBytes count what the window held before capping.
	TotalPackets int
	TotalBytes   int
	// Capped reports whether the window was cut.
	Capped bool
	// CutFrom and CutTo bound the part that was cut out.
	CutFrom, CutTo time.Time
	// CutPackets and CutBytes count what was cut out.
	CutPackets int
	CutBytes   int
	// MissingStart reports that the ring no longer held the beginning of the
	// window: the incident started before the ring reached back far enough.
	MissingStart bool
	// MissingEnd reports that the ring had nothing after the end of the
	// window, which happens when the daemon stopped before the tail.
	MissingEnd bool
}

// Note explains the window in one sentence, for the report and for the
// evidence row.
func (f Freeze) Note() string {
	if f.Capped {
		return fmt.Sprintf("long incident: kept the first and last %d bytes, cut %d bytes (%d packets) between %s and %s",
			f.Bytes, f.CutBytes, f.CutPackets,
			f.CutFrom.UTC().Format(time.RFC3339), f.CutTo.UTC().Format(time.RFC3339))
	}
	if f.MissingStart {
		return "the ring no longer held the packets from before the incident started"
	}
	return ""
}

// Freeze takes the window [from, to] out of the ring.
func (r *Ring) Freeze(from, to time.Time, cfg FreezeConfig) Freeze {
	cfg = cfg.withDefaults()
	pkts := r.Range(from, to)
	f := Freeze{
		From:         from,
		To:           to,
		Packets:      pkts,
		TotalPackets: len(pkts),
	}
	for _, p := range pkts {
		f.TotalBytes += len(p.Data)
	}
	f.Bytes = f.TotalBytes

	oldest := r.Oldest()
	if len(pkts) > 0 && oldest.After(from) {
		f.MissingStart = true
	}
	newest := r.Newest()
	if newest.Before(to) {
		f.MissingEnd = true
	}

	if f.TotalBytes <= int(cfg.MaxBytes) {
		return f
	}

	// Keep the head and the tail, drop the middle, and say so.
	head := int(cfg.MaxBytes / 2)
	tail := int(cfg.MaxBytes) - head
	kept := make([]Packet, 0, len(pkts))
	usedHead, usedTail := 0, 0
	for _, p := range pkts {
		if usedHead < head {
			kept = append(kept, p)
			usedHead += len(p.Data)
			continue
		}
		break
	}
	cutStart := len(kept)
	for i := len(pkts) - 1; i >= cutStart; i-- {
		if usedTail >= tail {
			break
		}
		kept = append(kept, pkts[i])
		usedTail += len(pkts[i].Data)
	}
	// The tail was collected backwards; put it back in order.
	for i, j := cutStart, len(kept)-1; i < j; i, j = i+1, j-1 {
		kept[i], kept[j] = kept[j], kept[i]
	}

	f.Packets = kept
	f.Bytes = 0
	for _, p := range kept {
		f.Bytes += len(p.Data)
	}
	f.Capped = true
	f.CutPackets = f.TotalPackets - len(kept)
	f.CutBytes = f.TotalBytes - f.Bytes
	if f.CutPackets > 0 {
		f.CutFrom = pkts[cutStart].At
		f.CutTo = pkts[len(pkts)-1].At
		if f.CutTo.Before(f.CutFrom) {
			f.CutFrom, f.CutTo = f.CutTo, f.CutFrom
		}
	}
	return f
}

// Newest returns the timestamp of the newest packet in the ring.
func (r *Ring) Newest() time.Time {
	r.mu.Lock()
	defer r.mu.Unlock()
	if len(r.segs) == 0 {
		return time.Time{}
	}
	return r.segs[len(r.segs)-1].end
}
