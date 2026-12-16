package probe

import (
	"context"
	"errors"
	"net"
	"net/netip"
	"syscall"
	"testing"
	"time"

	"github.com/miekg/dns"

	"github.com/lanpus/lastgasp/internal/event"
)

func TestResultEventShape(t *testing.T) {
	at := time.Date(2026, 12, 16, 3, 12, 7, 0, time.UTC)

	ok := Result{Layer: event.LayerInternet, Role: event.RoleInternet, Proto: "tcp", Target: "1.1.1.1:443", OK: true, Latency: 12400 * time.Microsecond}
	ev := ok.Event(at, "eth0")
	if ev.Kind != event.KindProbeOK || ev.Layer != event.LayerInternet || ev.Iface != "eth0" || !ev.At.Equal(at) {
		t.Errorf("ok event envelope wrong: %+v", ev)
	}
	if !ev.Bool("ok") || ev.Float("latency_ms") != 12.4 || ev.Str("role") != event.RoleInternet || ev.Str("proto") != "tcp" {
		t.Errorf("ok event data wrong: %+v", ev.Data)
	}
	if ev.Has("class") || ev.Has("error") {
		t.Errorf("ok event should not carry failure details: %+v", ev.Data)
	}

	fail := Result{Layer: event.LayerDNS, Role: event.RoleDNSConfigured, Proto: "dns-udp", Target: "192.168.1.1:53", Class: ClassTimeout, Err: "i/o timeout"}
	ev = fail.Event(at, "eth0")
	if ev.Kind != event.KindProbeFail || ev.Bool("ok") {
		t.Errorf("fail event envelope wrong: %+v", ev)
	}
	if ev.Str("class") != "timeout" || ev.Str("error") != "i/o timeout" {
		t.Errorf("fail event data wrong: %+v", ev.Data)
	}
	if ev.Has("latency_ms") {
		t.Errorf("failed probe should not claim a latency: %+v", ev.Data)
	}
}

func TestClassifyNetErr(t *testing.T) {
	cases := []struct {
		name string
		err  error
		want Class
	}{
		{"nil", nil, ""},
		{"context deadline", context.DeadlineExceeded, ClassTimeout},
		{"net timeout", &net.DNSError{IsTimeout: true}, ClassTimeout},
		{"refused", &net.OpError{Op: "dial", Net: "tcp", Err: syscall.ECONNREFUSED}, ClassRefused},
		{"network unreachable", &net.OpError{Op: "dial", Net: "tcp", Err: syscall.ENETUNREACH}, ClassUnreachable},
		{"host unreachable", &net.OpError{Op: "dial", Net: "tcp", Err: syscall.EHOSTUNREACH}, ClassUnreachable},
		{"other", errors.New("boom"), ClassError},
	}
	for _, c := range cases {
		if got := ClassifyNetErr(c.err); got != c.want {
			t.Errorf("%s: got %q, want %q", c.name, got, c.want)
		}
	}
}

func TestParseAddrUnmapsAndRejects(t *testing.T) {
	if a, ok := ParseAddr("::ffff:1.1.1.1"); !ok || !a.Is4() || a.String() != "1.1.1.1" {
		t.Errorf("mapped IPv4 not unmapped: %v %v", a, ok)
	}
	if _, ok := ParseAddr("not-an-ip"); ok {
		t.Error("garbage accepted as an address")
	}
}

func TestTCPToLocalListenerSucceeds(t *testing.T) {
	ln, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Skipf("cannot listen locally: %v", err)
	}
	defer ln.Close()
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			c.Close()
		}
	}()

	res := TCP(context.Background(), event.LayerInternet, event.RoleInternet, ln.Addr().String(), time.Second)
	if !res.OK {
		t.Fatalf("TCP to a local listener failed: class=%q err=%q", res.Class, res.Err)
	}
	if res.Latency <= 0 {
		t.Errorf("latency = %v, want > 0", res.Latency)
	}
}

func TestICMPWithoutPingerIsUnavailableNotFailed(t *testing.T) {
	res := ICMP(context.Background(), nil, event.LayerGateway, event.RoleGateway, netip.MustParseAddr("192.168.1.1"), time.Second)
	if res.OK || res.Class != ClassUnavailable {
		t.Fatalf("got ok=%v class=%q, want ClassUnavailable", res.OK, res.Class)
	}
}

func TestDNSWithLocalServer(t *testing.T) {
	pc, err := net.ListenPacket("udp", "127.0.0.1:0")
	if err != nil {
		t.Skipf("cannot listen on UDP locally: %v", err)
	}
	srv := &dns.Server{PacketConn: pc, Handler: dns.HandlerFunc(func(w dns.ResponseWriter, r *dns.Msg) {
		m := new(dns.Msg)
		m.SetReply(r)
		switch r.Question[0].Name {
		case "ok.test.":
			m.Answer = append(m.Answer, &dns.A{
				Hdr: dns.RR_Header{Name: "ok.test.", Rrtype: dns.TypeA, Class: dns.ClassINET, Ttl: 60},
				A:   net.ParseIP("93.184.216.34"),
			})
		case "nx.test.":
			m.Rcode = dns.RcodeNameError
		case "fail.test.":
			m.Rcode = dns.RcodeServerFailure
		}
		_ = w.WriteMsg(m)
	})}
	go func() { _ = srv.ActivateAndServe() }()
	defer srv.Shutdown()

	target := pc.LocalAddr().String()

	t.Run("answer is ok", func(t *testing.T) {
		res := dnsExchange(context.Background(), event.RoleDNSConfigured, target, "ok.test", 2*time.Second)
		if !res.OK || res.Layer != event.LayerDNS || res.Role != event.RoleDNSConfigured {
			t.Fatalf("got %+v, want ok", res)
		}
		if res.Target != target || res.Proto != "dns-udp" {
			t.Errorf("target/proto = %q/%q", res.Target, res.Proto)
		}
	})
	t.Run("NXDOMAIN is a classified failure", func(t *testing.T) {
		res := dnsExchange(context.Background(), event.RoleDNSPublic, target, "nx.test", 2*time.Second)
		if res.OK || res.Class != ClassNXDomain {
			t.Fatalf("got ok=%v class=%q, want NXDOMAIN", res.OK, res.Class)
		}
	})
	t.Run("SERVFAIL is a classified failure", func(t *testing.T) {
		res := dnsExchange(context.Background(), event.RoleDNSPublic, target, "fail.test", 2*time.Second)
		if res.OK || res.Class != ClassServFail {
			t.Fatalf("got ok=%v class=%q, want SERVFAIL", res.OK, res.Class)
		}
	})
	t.Run("silent resolver fails as no response", func(t *testing.T) {
		dead, err := net.ListenPacket("udp", "127.0.0.1:0")
		if err != nil {
			t.Skip("cannot bind throwaway UDP socket")
		}
		addr := dead.LocalAddr().String()
		dead.Close() // nothing listens here now
		res := dnsExchange(context.Background(), event.RoleDNSConfigured, addr, "ok.test", 300*time.Millisecond)
		if res.OK {
			t.Fatalf("probe against a dead resolver succeeded: %+v", res)
		}
		if res.Class == "" {
			t.Error("dead resolver failure has no class")
		}
	})
}

func TestDNSWithInvalidResolverIsUnavailable(t *testing.T) {
	res := DNS(context.Background(), event.RoleDNSConfigured, netip.Addr{}, "example.com", time.Second)
	if res.OK || res.Class != ClassUnavailable || res.Err != "no resolver configured" {
		t.Fatalf("got %+v", res)
	}
}
