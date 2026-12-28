package capture

import (
	"context"
	"os"
	"slices"
	"time"
)

// Freeze reads matching segments without holding the writer lock during I/O.
// Retain the head and tail only, even when the disk history spans gigabytes.
func (d *DiskWriter) Freeze(ctx context.Context, from, to time.Time, cfg FreezeConfig) (Freeze, error) {
	if err := d.Seal(); err != nil {
		return Freeze{}, err
	}
	d.mu.Lock()
	segments := slices.Clone(d.segments)
	d.mu.Unlock()
	cfg = cfg.withDefaults()
	f := Freeze{From: from, To: to, MissingStart: true, MissingEnd: true}
	var tail []Packet
	var tailBytes int
	headLimit := int(cfg.MaxBytes / 2)
	tailLimit := int(cfg.MaxBytes) - headLimit
	for _, seg := range segments {
		if seg.profile != d.cfg.Profile.String() || seg.to.Before(from) || seg.from.After(to) {
			continue
		}
		if err := ctx.Err(); err != nil {
			return Freeze{}, err
		}
		if !seg.from.After(from) {
			f.MissingStart = false
		}
		if !seg.to.Before(to) {
			f.MissingEnd = false
		}
		file, err := os.Open(seg.path)
		if err != nil {
			return Freeze{}, err
		}
		err = visitPcapng(file, func(p Packet) {
			if p.At.Before(from) || p.At.After(to) {
				return
			}
			p.Iface = seg.iface
			f.TotalPackets++
			f.TotalBytes += p.Bytes()
			if f.Bytes < headLimit {
				f.Packets = append(f.Packets, p)
				f.Bytes += p.Bytes()
				return
			}
			tail = append(tail, p)
			tailBytes += p.Bytes()
			for tailBytes > tailLimit && len(tail) > 1 {
				if f.CutPackets == 0 {
					f.CutFrom = tail[0].At
				}
				f.CutTo = tail[0].At
				f.CutPackets++
				f.CutBytes += tail[0].Bytes()
				tailBytes -= tail[0].Bytes()
				tail[0] = Packet{}
				tail = tail[1:]
			}
		})
		file.Close()
		if err != nil {
			return Freeze{}, err
		}
	}
	f.Packets = append(f.Packets, tail...)
	f.Bytes += tailBytes
	f.Capped = f.CutPackets > 0
	return f, nil
}
