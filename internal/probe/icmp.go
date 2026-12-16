package probe

import (
	"context"
	"net/netip"
	"time"

	"github.com/lanpus/lastgasp/internal/event"
)

// ICMP sends one echo request through p. When p is nil (no permission for a
// ping or raw socket) the result is ClassUnavailable and callers should treat
// the signal as absent rather than failed.
func ICMP(ctx context.Context, p Pinger, layer event.Layer, role string, target netip.Addr, timeout time.Duration) Result {
	target = target.Unmap()
	res := Result{Layer: layer, Role: role, Proto: "icmp", Target: target.String()}
	if p == nil {
		res.Class = ClassUnavailable
		res.Err = "ICMP echo is not permitted for this process"
		return res
	}
	ctx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()
	rtt, err := p.Ping(ctx, target, timeout)
	if err != nil {
		res.Err = err.Error()
		res.Class = ClassifyNetErr(err)
		if res.Class == ClassError {
			// A raw socket that cannot reach the host surfaces as a generic
			// read error; without more detail "no response" is the honest label.
			res.Class = ClassNoResponse
		}
		return res
	}
	res.OK = true
	res.Latency = rtt
	return res
}
