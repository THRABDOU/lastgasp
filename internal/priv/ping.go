// Package priv is the only package in LastGasp allowed to need elevated
// privileges. In Phase 1 that is the ICMP echo socket (CAP_NET_RAW, or an
// unprivileged ping socket where the kernel allows it).
//
// Everything else — diagnosis, replay, reports — imports no socket code, so
// `lastgasp open case.gasp` cannot need admin rights by construction.
package priv

import (
	"context"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"os"
	"sync"
	"sync/atomic"
	"time"

	"golang.org/x/net/icmp"
	"golang.org/x/net/ipv4"
)

// ErrUnsupported is returned when this process cannot open an ICMP socket.
var ErrUnsupported = errors.New("priv: ICMP echo is not available to this process")

// Pinger sends one ICMP echo request and waits for the matching reply.
// internal/probe depends on this shape, not on this package.
type Pinger interface {
	Ping(ctx context.Context, addr netip.Addr, timeout time.Duration) (time.Duration, error)
}

// icmpPinger is a single-socket IPv4 echo client. Ping serialises access so
// concurrent callers cannot consume each other's replies.
type icmpPinger struct {
	conn *icmp.PacketConn
	seq  atomic.Uint32
	mu   sync.Mutex
}

// Ping sends an echo request to addr and returns the round-trip time.
func (p *icmpPinger) Ping(ctx context.Context, addr netip.Addr, timeout time.Duration) (time.Duration, error) {
	addr = addr.Unmap()
	if !addr.Is4() {
		return 0, fmt.Errorf("priv: only IPv4 echo is implemented in v0.1")
	}
	if err := ctx.Err(); err != nil {
		return 0, err
	}

	p.mu.Lock()
	defer p.mu.Unlock()

	seq := int(p.seq.Add(1) & 0xffff)
	id := os.Getpid() & 0xffff
	msg := icmp.Message{
		Type: ipv4.ICMPTypeEcho,
		Code: 0,
		Body: &icmp.Echo{ID: id, Seq: seq, Data: []byte("lastgasp")},
	}
	wire, err := msg.Marshal(nil)
	if err != nil {
		return 0, err
	}

	deadline := time.Now().Add(timeout)
	if d, ok := ctx.Deadline(); ok && d.Before(deadline) {
		deadline = d
	}
	if err := p.conn.SetDeadline(deadline); err != nil {
		return 0, err
	}

	// Cancel a blocked read promptly when the context is done.
	done := make(chan struct{})
	defer close(done)
	go func() {
		select {
		case <-ctx.Done():
			_ = p.conn.SetDeadline(time.Now())
		case <-done:
		}
	}()

	start := time.Now()
	dst := &net.IPAddr{IP: net.IP(addr.AsSlice())}
	if _, err := p.conn.WriteTo(wire, dst); err != nil {
		if ctx.Err() != nil {
			return 0, ctx.Err()
		}
		return 0, err
	}

	buf := make([]byte, 1500)
	for {
		n, _, err := p.conn.ReadFrom(buf)
		if err != nil {
			if ctx.Err() != nil {
				return 0, ctx.Err()
			}
			return 0, err
		}
		reply, err := icmp.ParseMessage(1, buf[:n])
		if err != nil {
			continue
		}
		if reply.Type != ipv4.ICMPTypeEchoReply {
			continue
		}
		echo, ok := reply.Body.(*icmp.Echo)
		if !ok || echo.Seq != seq {
			continue
		}
		// Ping sockets have their identifier rewritten by the kernel, so the
		// sequence number is the only reliable matcher. A raw socket replies
		// with our own ID; checking it would be stricter but not portable.
		return time.Since(start), nil
	}
}

// Close releases the socket.
func (p *icmpPinger) Close() error {
	if p.conn == nil {
		return nil
	}
	return p.conn.Close()
}
