// Package probe runs active measurements against the network path and turns
// each one into a probe.ok / probe.fail Event. A probe never panics, never
// blocks longer than its timeout, and always classifies its failure so the
// rules can tell "refused" from "timed out" from "no route".
package probe

import (
	"context"
	"errors"
	"net"
	"net/netip"
	"os"
	"syscall"
	"time"

	"github.com/lanpus/lastgasp/internal/event"
)

// Class is a coarse, stable failure classification.
type Class string

const (
	ClassTimeout     Class = "timeout"
	ClassRefused     Class = "refused"
	ClassUnreachable Class = "unreachable"
	ClassNoRoute     Class = "no_route"
	ClassNXDomain    Class = "nxdomain"
	ClassServFail    Class = "servfail"
	ClassNoResponse  Class = "no_response"
	ClassUnavailable Class = "unavailable"
	ClassError       Class = "error"
)

// Defaults. Every one of these can be overridden from the CLI.
var (
	DefaultInternetTargets = []string{"1.1.1.1:443", "8.8.8.8:443"}
	DefaultPublicResolver  = "1.1.1.1"
	DefaultDNSName         = "example.com"
)

// Result is one probe's outcome.
type Result struct {
	Layer   event.Layer
	Role    string // event.RoleGateway, RoleInternet, RoleDNSConfigured, RoleDNSPublic
	Proto   string // icmp, tcp, dns-udp, dns-tcp
	Target  string // human-readable target, e.g. "1.1.1.1:443"
	OK      bool
	Latency time.Duration
	Class   Class
	Err     string
}

// Event converts the result into the event vocabulary the rules read.
func (r Result) Event(at time.Time, iface string) event.Event {
	kind := event.KindProbeFail
	if r.OK {
		kind = event.KindProbeOK
	}
	data := map[string]any{
		"layer":  r.Layer.String(),
		"role":   r.Role,
		"proto":  r.Proto,
		"target": r.Target,
		"ok":     r.OK,
	}
	if r.OK {
		data["latency_ms"] = float64(r.Latency.Microseconds()) / 1000
	}
	if r.Class != "" {
		data["class"] = string(r.Class)
	}
	if r.Err != "" {
		data["error"] = r.Err
	}
	return event.New(at, iface, r.Layer, kind, data)
}

// Pinger is the ICMP capability a caller must supply. It matches priv.Pinger
// without importing priv, so unprivileged paths never link socket code.
type Pinger interface {
	Ping(ctx context.Context, addr netip.Addr, timeout time.Duration) (time.Duration, error)
}

// ClassifyNetErr maps a dial/read error to a Class.
func ClassifyNetErr(err error) Class {
	if err == nil {
		return ""
	}
	if errors.Is(err, context.DeadlineExceeded) || errors.Is(err, os.ErrDeadlineExceeded) {
		return ClassTimeout
	}
	var ne net.Error
	if errors.As(err, &ne) && ne.Timeout() {
		return ClassTimeout
	}
	switch {
	case errors.Is(err, syscall.ECONNREFUSED):
		return ClassRefused
	case errors.Is(err, syscall.ENETUNREACH), errors.Is(err, syscall.EHOSTUNREACH):
		return ClassUnreachable
	}
	return ClassError
}

// ParseAddr parses an IP literal (with optional port stripped elsewhere).
func ParseAddr(s string) (netip.Addr, bool) {
	a, err := netip.ParseAddr(s)
	if err != nil {
		return netip.Addr{}, false
	}
	return a.Unmap(), true
}
