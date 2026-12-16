//go:build linux

// Package lab's test builds a client, router and internet out of Linux
// network namespaces, injects the Phase 1 faults, and runs the real
// `lastgasp doctor` binary against them.
//
//	client (192.168.1.42/24) -- router (192.168.1.1 / 10.0.0.1) -- inet (10.0.0.2)
//	                              |
//	                              +-- blackhole route 203.0.113.0/24 (fault: upstream)
//
// inet owns 203.0.113.0/24 on loopback: two TCP/443 targets and two resolvers
// (configured and public). It needs root (for namespaces), iproute2 and Linux;
// otherwise it skips so `go test ./...` stays portable.
package lab

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/miekg/dns"

	"github.com/lanpus/lastgasp/internal/doctor"
)

const (
	labTargetA   = "203.0.113.10"
	labTargetB   = "203.0.113.11"
	labPublicDNS = "203.0.113.53"
	labConfigDNS = "203.0.113.54"

	clientAddr = "192.168.1.42/24"
	routerAddr = "192.168.1.1/24"
	gatewayIP  = "192.168.1.1"
)

// TestMain doubles as the helper-process entry point. The helpers (TCP echo
// listener and DNS server) have to run inside the lab namespaces, so the test
// re-executes itself with "ip netns exec".
func TestMain(m *testing.M) {
	if mode := os.Getenv("LASTGASP_LAB_HELPER"); mode != "" {
		os.Exit(runHelper(mode))
	}
	os.Exit(m.Run())
}

func runHelper(mode string) int {
	addrs := strings.Split(os.Getenv("LASTGASP_LAB_ADDRS"), ",")
	ready := os.Getenv("LASTGASP_LAB_READY")
	switch mode {
	case "tcp":
		for _, addr := range addrs {
			ln, err := net.Listen("tcp4", addr)
			if err != nil {
				fmt.Fprintf(os.Stderr, "lab tcp helper: listen %s: %v\n", addr, err)
				return 1
			}
			go func(l net.Listener) {
				for {
					c, err := l.Accept()
					if err != nil {
						return
					}
					_ = c.Close()
				}
			}(ln)
		}
	case "dns":
		for _, addr := range addrs {
			pc, err := net.ListenPacket("udp4", addr)
			if err != nil {
				fmt.Fprintf(os.Stderr, "lab dns helper: listen %s: %v\n", addr, err)
				return 1
			}
			srv := &dns.Server{PacketConn: pc, Handler: dns.HandlerFunc(handleDNS)}
			go func() { _ = srv.ActivateAndServe() }()
		}
	default:
		fmt.Fprintf(os.Stderr, "lab helper: unknown mode %q\n", mode)
		return 1
	}
	if ready != "" {
		if err := os.WriteFile(ready, []byte("ok\n"), 0o644); err != nil {
			fmt.Fprintf(os.Stderr, "lab helper: ready file: %v\n", err)
			return 1
		}
	}
	select {}
}

func handleDNS(w dns.ResponseWriter, r *dns.Msg) {
	m := new(dns.Msg)
	m.SetReply(r)
	if len(r.Question) > 0 && r.Question[0].Qtype == dns.TypeA {
		m.Answer = append(m.Answer, &dns.A{
			Hdr: dns.RR_Header{Name: r.Question[0].Name, Rrtype: dns.TypeA, Class: dns.ClassINET, Ttl: 60},
			A:   net.ParseIP("198.51.100.7"),
		})
	}
	_ = w.WriteMsg(m)
}

// --- the binary under test ---------------------------------------------------

var (
	binOnce sync.Once
	binPath string
	binErr  error
)

// labBinary returns the path to a real lastgasp binary: LASTGASP_BIN when the
// caller built one (CI does, to avoid invoking Go under sudo), otherwise a
// fresh `go build` of ./cmd/lastgasp.
func labBinary(t *testing.T) string {
	t.Helper()
	binOnce.Do(func() {
		if p := os.Getenv("LASTGASP_BIN"); p != "" {
			binPath = p
			return
		}
		dir, err := os.MkdirTemp("", "lastgasp-lab-bin-*")
		if err != nil {
			binErr = err
			return
		}
		binPath = filepath.Join(dir, "lastgasp")
		cmd := exec.Command("go", "build", "-o", binPath, "./cmd/lastgasp")
		cmd.Dir = ".."
		if out, err := cmd.CombinedOutput(); err != nil {
			binErr = fmt.Errorf("build lastgasp: %v\n%s", err, out)
		}
	})
	if binErr != nil {
		t.Fatal(binErr)
	}
	return binPath
}

// --- lab construction --------------------------------------------------------

type helper struct {
	cancel context.CancelFunc
	once   sync.Once
	done   chan struct{}
}

func (h *helper) stop() {
	h.once.Do(func() {
		h.cancel()
		<-h.done
	})
}

type lab struct {
	t         *testing.T
	nsClient  string
	nsRouter  string
	nsInet    string
	resolv    string
	binary    string
	configDNS *helper
}

func (l *lab) run(name string, args ...string) string {
	l.t.Helper()
	out, err := exec.Command(name, args...).CombinedOutput()
	if err != nil {
		l.t.Fatalf("%s %s: %v\n%s", name, strings.Join(args, " "), err, out)
	}
	return strings.TrimSpace(string(out))
}

// ip runs `ip -n <ns> ...`.
func (l *lab) ip(ns string, args ...string) string {
	l.t.Helper()
	return l.run("ip", append([]string{"-n", ns}, args...)...)
}

func (l *lab) startHelper(name, ns, mode string, addrs ...string) *helper {
	l.t.Helper()
	self, err := os.Executable()
	if err != nil {
		l.t.Fatalf("locate test binary: %v", err)
	}
	ready := filepath.Join(filepath.Dir(l.resolv), "ready-"+name)
	_ = os.Remove(ready)

	ctx, cancel := context.WithCancel(context.Background())
	cmd := exec.CommandContext(ctx, "ip", "netns", "exec", ns, self)
	cmd.Env = append(os.Environ(),
		"LASTGASP_LAB_HELPER="+mode,
		"LASTGASP_LAB_ADDRS="+strings.Join(addrs, ","),
		"LASTGASP_LAB_READY="+ready,
	)
	cmd.Stdout = os.Stdout
	cmd.Stderr = os.Stderr
	if err := cmd.Start(); err != nil {
		cancel()
		l.t.Fatalf("start %s helper: %v", name, err)
	}
	h := &helper{cancel: cancel, done: make(chan struct{})}
	go func() {
		_ = cmd.Wait()
		close(h.done)
	}()
	l.t.Cleanup(h.stop)

	deadline := time.Now().Add(10 * time.Second)
	for {
		if _, err := os.Stat(ready); err == nil {
			return h
		}
		select {
		case <-h.done:
			l.t.Fatalf("%s helper exited before becoming ready", name)
		default:
		}
		if time.Now().After(deadline) {
			h.stop()
			l.t.Fatalf("%s helper did not become ready within 10s", name)
		}
		time.Sleep(20 * time.Millisecond)
	}
}

func newLab(t *testing.T) *lab {
	t.Helper()
	if os.Geteuid() != 0 {
		t.Skip("network-namespace lab needs root; run the compiled lab test with sudo")
	}
	if _, err := exec.LookPath("ip"); err != nil {
		t.Skip("iproute2 (ip) is not installed")
	}

	suffix := fmt.Sprintf("lg%d", os.Getpid())
	l := &lab{
		t:        t,
		nsClient: suffix + "c",
		nsRouter: suffix + "r",
		nsInet:   suffix + "i",
		binary:   labBinary(t),
	}
	dir := t.TempDir()
	l.resolv = filepath.Join(dir, "resolv.conf")
	if err := os.WriteFile(l.resolv, []byte("nameserver "+labConfigDNS+"\n"), 0o644); err != nil {
		t.Fatal(err)
	}

	// Start from a clean slate in case an earlier run was killed.
	for _, ns := range []string{l.nsClient, l.nsRouter, l.nsInet} {
		_ = exec.Command("ip", "netns", "del", ns).Run()
	}
	for _, ns := range []string{l.nsClient, l.nsRouter, l.nsInet} {
		ns := ns
		l.run("ip", "netns", "add", ns)
		t.Cleanup(func() { _ = exec.Command("ip", "netns", "del", ns).Run() })
	}

	// Cables: client lgc0 <-> router lgr0, router lgr1 <-> inet lgi0.
	l.run("ip", "link", "add", "lgc0", "type", "veth", "peer", "name", "lgr0")
	l.run("ip", "link", "set", "lgc0", "netns", l.nsClient)
	l.run("ip", "link", "set", "lgr0", "netns", l.nsRouter)
	l.run("ip", "link", "add", "lgr1", "type", "veth", "peer", "name", "lgi0")
	l.run("ip", "link", "set", "lgr1", "netns", l.nsRouter)
	l.run("ip", "link", "set", "lgi0", "netns", l.nsInet)

	// Client: one address and a default route through the router.
	l.ip(l.nsClient, "link", "set", "lo", "up")
	l.ip(l.nsClient, "addr", "add", clientAddr, "dev", "lgc0")
	l.ip(l.nsClient, "link", "set", "lgc0", "up")
	l.ip(l.nsClient, "route", "add", "default", "via", gatewayIP)

	// Router: LAN and WAN sides, forwarding on, default route upstream.
	l.ip(l.nsRouter, "link", "set", "lo", "up")
	l.ip(l.nsRouter, "addr", "add", routerAddr, "dev", "lgr0")
	l.ip(l.nsRouter, "addr", "add", "10.0.0.1/24", "dev", "lgr1")
	l.ip(l.nsRouter, "link", "set", "lgr0", "up")
	l.ip(l.nsRouter, "link", "set", "lgr1", "up")
	l.run("ip", "netns", "exec", l.nsRouter, "sh", "-c", "echo 1 > /proc/sys/net/ipv4/ip_forward")
	l.ip(l.nsRouter, "route", "add", "default", "via", "10.0.0.2")

	// Internet: upstream next hop, the fake public prefix on loopback, and a
	// return route to the client LAN.
	l.ip(l.nsInet, "link", "set", "lo", "up")
	l.ip(l.nsInet, "addr", "add", "10.0.0.2/24", "dev", "lgi0")
	l.ip(l.nsInet, "link", "set", "lgi0", "up")
	for _, a := range []string{labTargetA + "/32", labTargetB + "/32", labPublicDNS + "/32", labConfigDNS + "/32"} {
		l.ip(l.nsInet, "addr", "add", a, "dev", "lo")
	}
	l.ip(l.nsInet, "route", "add", "192.168.1.0/24", "via", "10.0.0.1")

	// Services "on the internet": two TCP/443 targets and two resolvers.
	l.startHelper("tcp", l.nsInet, "tcp", labTargetA+":443", labTargetB+":443")
	l.startHelper("public-dns", l.nsInet, "dns", labPublicDNS+":53")
	l.configDNS = l.startHelper("config-dns", l.nsInet, "dns", labConfigDNS+":53")
	return l
}

// doctor runs the real binary inside the client namespace and decodes its JSON.
func (l *lab) doctor(timeout time.Duration) (doctor.Report, int) {
	l.t.Helper()
	args := []string{
		"netns", "exec", l.nsClient, l.binary,
		"doctor", "--json", "--timeout", timeout.String(),
		"--target", labTargetA + ":443",
		"--target", labTargetB + ":443",
		"--public-dns", labPublicDNS,
	}
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	cmd := exec.CommandContext(ctx, "ip", args...)
	cmd.Env = append(os.Environ(), "LASTGASP_RESOLV_CONF="+l.resolv)
	var stdout, stderr bytes.Buffer
	cmd.Stdout, cmd.Stderr = &stdout, &stderr

	err := cmd.Run()
	exit := 0
	if err != nil {
		var ee *exec.ExitError
		if !errors.As(err, &ee) {
			l.t.Fatalf("run doctor: %v\nstderr:\n%s", err, stderr.String())
		}
		exit = ee.ExitCode()
	}
	var rep doctor.Report
	if jerr := json.Unmarshal(stdout.Bytes(), &rep); jerr != nil {
		l.t.Fatalf("doctor did not emit a JSON report (exit %d): %v\nstdout:\n%s\nstderr:\n%s",
			exit, jerr, stdout.String(), stderr.String())
	}
	return rep, exit
}

// --- the lab faults ----------------------------------------------------------

// TestLabFaults is the Phase 1 exit gate: against a real Linux kernel, the
// real binary must name the broken layer for every fault, and do it in under
// five seconds.
func TestLabFaults(t *testing.T) {
	cases := []struct {
		name        string
		inject      func(l *lab)
		wantLayer   string
		wantStatus  string
		wantConf    string
		wantExit    int
		wantVerdict string
	}{
		{
			name:        "healthy",
			wantLayer:   "none",
			wantStatus:  "healthy",
			wantConf:    "high",
			wantExit:    0,
			wantVerdict: "looks healthy",
		},
		{
			name:        "cable down (link down)",
			inject:      func(l *lab) { l.ip(l.nsClient, "link", "set", "lgc0", "down") },
			wantLayer:   "link",
			wantStatus:  "broken",
			wantConf:    "high",
			wantExit:    2,
			wantVerdict: "is down",
		},
		{
			name: "DHCP failed (self-assigned address only)",
			inject: func(l *lab) {
				l.ip(l.nsClient, "addr", "flush", "dev", "lgc0")
				l.ip(l.nsClient, "addr", "add", "169.254.10.42/16", "dev", "lgc0")
			},
			wantLayer:   "address",
			wantStatus:  "broken",
			wantConf:    "high",
			wantExit:    2,
			wantVerdict: "DHCP failed",
		},
		{
			name:        "gateway unreachable at ARP level",
			inject:      func(l *lab) { l.ip(l.nsRouter, "addr", "del", routerAddr, "dev", "lgr0") },
			wantLayer:   "gateway",
			wantStatus:  "broken",
			wantConf:    "high",
			wantExit:    2,
			wantVerdict: "ARP resolution failed",
		},
		{
			name:        "upstream blackhole",
			inject:      func(l *lab) { l.ip(l.nsRouter, "route", "add", "blackhole", "203.0.113.0/24") },
			wantLayer:   "internet",
			wantStatus:  "broken",
			wantConf:    "high",
			wantExit:    2,
			wantVerdict: "Everything beyond the router stopped answering",
		},
		{
			name:        "dead configured resolver",
			inject:      func(l *lab) { l.configDNS.stop() },
			wantLayer:   "dns",
			wantStatus:  "broken",
			wantConf:    "high",
			wantExit:    2,
			wantVerdict: "configured DNS resolver",
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			l := newLab(t)
			if tc.inject != nil {
				tc.inject(l)
			}
			start := time.Now()
			rep, exit := l.doctor(time.Second)
			elapsed := time.Since(start)

			t.Logf("verdict in %s: [%s/%s %s] %s",
				elapsed.Round(time.Millisecond), rep.Verdict.Status, rep.Verdict.BrokenLayer,
				rep.Verdict.Confidence, rep.Verdict.Verdict)

			if exit != tc.wantExit {
				t.Errorf("process exit code = %d, want %d", exit, tc.wantExit)
			}
			if rep.ExitCode != tc.wantExit {
				t.Errorf("report exit_code = %d, want %d", rep.ExitCode, tc.wantExit)
			}
			if rep.Verdict.BrokenLayer != tc.wantLayer {
				t.Errorf("broken_layer = %q, want %q", rep.Verdict.BrokenLayer, tc.wantLayer)
			}
			if rep.Verdict.Status != tc.wantStatus {
				t.Errorf("status = %q, want %q", rep.Verdict.Status, tc.wantStatus)
			}
			if string(rep.Verdict.Confidence) != tc.wantConf {
				t.Errorf("confidence = %q, want %q", rep.Verdict.Confidence, tc.wantConf)
			}
			if !strings.Contains(rep.Verdict.Verdict, tc.wantVerdict) {
				t.Errorf("verdict %q does not contain %q", rep.Verdict.Verdict, tc.wantVerdict)
			}
			if elapsed > 5*time.Second {
				t.Errorf("doctor took %s, want under 5s", elapsed.Round(time.Millisecond))
			}
		})
	}
}
