package probe

import (
	"context"
	"net"
	"net/netip"
	"strconv"
	"time"

	"github.com/miekg/dns"

	"github.com/lanpus/lastgasp/internal/event"
)

// DNS asks server for an A record of name on port 53. It uses UDP first and
// retries over TCP when the reply is truncated. The answer itself is not
// important; whether a real, non-error answer came back is.
func DNS(ctx context.Context, role string, server netip.Addr, name string, timeout time.Duration) Result {
	server = server.Unmap()
	if !server.IsValid() {
		return Result{
			Layer: event.LayerDNS,
			Role:  role,
			Proto: "dns-udp",
			Class: ClassUnavailable,
			Err:   "no resolver configured",
		}
	}
	return dnsExchange(ctx, role, net.JoinHostPort(server.String(), "53"), name, timeout)
}

// dnsExchange is the transport part of a DNS probe, split out so tests can
// point it at a local server on an ephemeral port.
func dnsExchange(ctx context.Context, role, target, name string, timeout time.Duration) Result {
	res := Result{Layer: event.LayerDNS, Role: role, Proto: "dns-udp", Target: target}

	q := new(dns.Msg)
	q.SetQuestion(dns.Fqdn(name), dns.TypeA)
	q.RecursionDesired = true

	c := &dns.Client{Net: "udp", Timeout: timeout}
	reply, rtt, err := c.ExchangeContext(ctx, q, target)
	if err == nil && reply != nil && reply.Truncated {
		c = &dns.Client{Net: "tcp", Timeout: timeout}
		res.Proto = "dns-tcp"
		reply, rtt, err = c.ExchangeContext(ctx, q, target)
	}
	res.Latency = rtt
	if err != nil {
		res.Class = ClassifyNetErr(err)
		if res.Class == ClassError {
			res.Class = ClassNoResponse
		}
		res.Err = err.Error()
		return res
	}
	if reply == nil {
		res.Class = ClassNoResponse
		res.Err = "empty reply"
		return res
	}
	switch reply.Rcode {
	case dns.RcodeSuccess:
		res.OK = true
	case dns.RcodeNameError:
		res.Class = ClassNXDomain
		res.Err = "NXDOMAIN"
	case dns.RcodeServerFailure:
		res.Class = ClassServFail
		res.Err = "SERVFAIL"
	default:
		res.Class = ClassError
		if s, ok := dns.RcodeToString[reply.Rcode]; ok {
			res.Err = s
		} else {
			res.Err = "rcode " + strconv.Itoa(reply.Rcode)
		}
	}
	return res
}
