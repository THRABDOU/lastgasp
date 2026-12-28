package capture

import (
	"sync"
	"time"
)

// Packet is one captured frame as the ring keeps it.
type Packet struct {
	// At is when the frame was captured.
	At time.Time
	// Data holds the bytes that are kept. For a headers-only packet this is
	// the link, network and transport headers; the payload is gone.
	Data []byte
	// OrigLen is the length of the frame on the wire, even when only the
	// headers were kept. Wireshark shows the difference.
	OrigLen int
	// Iface is the interface the frame came from.
	Iface string
	// Profile is the recognized filter label from a stored PCAPNG interface.
	Profile string
	// Note explains why the packet is in the ring ("dns", "tcp flags", ...).
	Note string
}

// Bytes returns the size of the packet in the ring.
func (p Packet) Bytes() int { return len(p.Data) }

// RingConfig bounds the rolling capture buffer.
type RingConfig struct {
	// MaxBytes is the memory budget of the ring. Default 64 MiB.
	MaxBytes int64
	// MaxAge is how far back the ring reaches. Default 10 minutes.
	MaxAge time.Duration
	// SegmentBytes is the size a segment grows to before a new one starts.
	// Default 1 MiB.
	SegmentBytes int
	// SegmentPackets is the number of packets a segment holds before a new
	// one starts. Default 1024.
	SegmentPackets int
}

func (c RingConfig) withDefaults() RingConfig {
	if c.MaxBytes <= 0 {
		c.MaxBytes = 64 << 20
	}
	if c.MaxAge <= 0 {
		c.MaxAge = 10 * time.Minute
	}
	if c.SegmentBytes <= 0 {
		c.SegmentBytes = 1 << 20
	}
	if c.SegmentPackets <= 0 {
		c.SegmentPackets = 1024
	}
	return c
}

// Stats are the counters of a ring. They are reported in `status`, because a
// capture that silently drops packets is worse than no capture at all.
type Stats struct {
	// Seen is every frame the ring was offered.
	Seen uint64 `json:"seen"`
	// Kept is every frame the ring stored.
	Kept uint64 `json:"kept"`
	// Filtered is every frame the profile dropped on purpose.
	Filtered uint64 `json:"filtered"`
	// Evicted is every frame that left the ring because the window moved on.
	// That is the normal life of a rolling buffer, not an error.
	Evicted uint64 `json:"evicted"`
	// Bytes is the size of the ring right now.
	Bytes int64 `json:"bytes"`
	// Packets is the number of packets in the ring right now.
	Packets int64 `json:"packets"`
	// Segments is the number of segments in the ring right now.
	Segments int64 `json:"segments"`
	// Oldest is the timestamp of the oldest packet in the ring.
	Oldest time.Time `json:"oldest,omitempty"`
	// Newest is the timestamp of the newest packet in the ring.
	Newest time.Time `json:"newest,omitempty"`
}

type segment struct {
	start   time.Time
	end     time.Time
	packets []Packet
	bytes   int
}

// Ring is the rolling capture buffer: a list of short segments that is
// trimmed by age and by size. It is safe for concurrent use.
type Ring struct {
	mu  sync.Mutex
	cfg RingConfig

	segs   []*segment
	bytes  int64
	stats  Stats
	nowFn  func() time.Time
	closed bool
}

// NewRing builds a ring with the given bounds.
func NewRing(cfg RingConfig, now func() time.Time) *Ring {
	if now == nil {
		now = time.Now
	}
	return &Ring{cfg: cfg.withDefaults(), nowFn: now}
}

// Config returns the ring's bounds.
func (r *Ring) Config() RingConfig { return r.cfg }

// Write stores one frame. The profile has already decided what to keep, so
// the ring only sees frames it should keep.
func (r *Ring) Write(p Packet) {
	if len(p.Data) == 0 {
		return
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	r.stats.Seen++
	if r.closed {
		return
	}
	if p.OrigLen <= 0 {
		p.OrigLen = len(p.Data)
	}
	// A frame bigger than the whole ring would evict everything and still not
	// fit, so it is dropped and counted.
	if int64(len(p.Data)) > r.cfg.MaxBytes {
		r.stats.Evicted++
		return
	}
	if len(r.segs) == 0 {
		r.segs = append(r.segs, &segment{start: p.At, end: p.At})
	}
	seg := r.segs[len(r.segs)-1]
	if len(seg.packets) > 0 && (seg.bytes >= r.cfg.SegmentBytes || len(seg.packets) >= r.cfg.SegmentPackets) {
		seg = &segment{start: p.At, end: p.At}
		r.segs = append(r.segs, seg)
	}
	seg.packets = append(seg.packets, p)
	seg.bytes += len(p.Data)
	seg.end = p.At
	r.bytes += int64(len(p.Data))
	r.stats.Kept++
	r.stats.Bytes = r.bytes
	r.stats.Packets++
	r.trim(p.At)
}

// Filtered records that the profile dropped a frame on purpose.
func (r *Ring) Filtered() {
	r.mu.Lock()
	r.stats.Seen++
	r.stats.Filtered++
	r.mu.Unlock()
}

// trim evicts what no longer belongs in the ring: first the packets that are
// older than the age budget, then the oldest segments while the ring is over
// its byte budget. The caller holds the lock.
func (r *Ring) trim(now time.Time) {
	for len(r.segs) > 0 {
		seg := r.segs[0]
		// Age first: drop the packets that fell out of the window. They are
		// the oldest ones, so they sit at the front of the oldest segment.
		for len(seg.packets) > 0 && r.cfg.MaxAge > 0 && now.Sub(seg.packets[0].At) > r.cfg.MaxAge {
			p := seg.packets[0]
			seg.packets = seg.packets[1:]
			seg.bytes -= len(p.Data)
			r.bytes -= int64(len(p.Data))
			r.stats.Evicted++
			r.stats.Packets--
		}
		if len(seg.packets) == 0 {
			r.segs = r.segs[1:]
			continue
		}
		if r.bytes <= r.cfg.MaxBytes {
			break
		}
		// Too big: the whole oldest segment goes.
		r.bytes -= int64(seg.bytes)
		r.stats.Evicted += uint64(len(seg.packets))
		r.stats.Packets -= int64(len(seg.packets))
		r.segs = r.segs[1:]
	}
	r.stats.Segments = int64(len(r.segs))
	if len(r.segs) > 0 {
		r.stats.Oldest = r.segs[0].packets[0].At
		r.stats.Newest = r.segs[len(r.segs)-1].end
	}
	r.stats.Bytes = r.bytes
}

// Stats returns a snapshot of the counters.
func (r *Ring) Stats() Stats {
	r.mu.Lock()
	defer r.mu.Unlock()
	s := r.stats
	s.Bytes = r.bytes
	s.Packets = int64(r.packetCount())
	s.Segments = int64(len(r.segs))
	if len(r.segs) > 0 {
		s.Oldest = r.segs[0].packets[0].At
		s.Newest = r.segs[len(r.segs)-1].end
	}
	return s
}

// packetCount is the number of packets in the ring. The caller holds the lock.
func (r *Ring) packetCount() int {
	n := 0
	for _, s := range r.segs {
		n += len(s.packets)
	}
	return n
}

// Close stops the ring from accepting more frames.
func (r *Ring) Close() {
	r.mu.Lock()
	r.closed = true
	r.mu.Unlock()
}

// Len returns the number of packets in the ring.
func (r *Ring) Len() int {
	r.mu.Lock()
	defer r.mu.Unlock()
	return r.packetCount()
}

// Range returns the packets in [from, to], oldest first.
func (r *Ring) Range(from, to time.Time) []Packet {
	r.mu.Lock()
	defer r.mu.Unlock()
	var out []Packet
	for _, seg := range r.segs {
		if seg.end.Before(from) {
			continue
		}
		if seg.start.After(to) {
			break
		}
		for _, p := range seg.packets {
			if p.At.Before(from) || p.At.After(to) {
				continue
			}
			out = append(out, p)
		}
	}
	return out
}

// Oldest returns the timestamp of the oldest packet in the ring.
func (r *Ring) Oldest() time.Time {
	r.mu.Lock()
	defer r.mu.Unlock()
	if len(r.segs) == 0 || len(r.segs[0].packets) == 0 {
		return time.Time{}
	}
	return r.segs[0].packets[0].At
}
