package probe

import (
	"context"
	"net"
	"time"

	"github.com/lanpus/lastgasp/internal/event"
)

// TCP measures whether a TCP handshake to target (host:port) completes and how
// long it took. A completed handshake proves the path works end to end even
// when ICMP is filtered, which is why it is the primary Internet signal.
func TCP(ctx context.Context, layer event.Layer, role, target string, timeout time.Duration) Result {
	res := Result{Layer: layer, Role: role, Proto: "tcp", Target: target}
	ctx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()

	d := net.Dialer{}
	start := time.Now()
	conn, err := d.DialContext(ctx, "tcp4", target)
	res.Latency = time.Since(start)
	if err != nil {
		res.Class = ClassifyNetErr(err)
		res.Err = err.Error()
		return res
	}
	_ = conn.Close()
	res.OK = true
	return res
}
