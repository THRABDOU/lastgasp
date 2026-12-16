package doctor

import (
	"context"
	"encoding/json"
	"net"
	"net/netip"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/lanpus/lastgasp/internal/event"
	"github.com/lanpus/lastgasp/internal/probe"
	"github.com/lanpus/lastgasp/internal/watch"
)

var testAt = time.Date(2026, 12, 16, 3, 12, 7, 0, time.UTC)

// --- fakes -----------------------------------------------------------------

// fakeSnapshotter returns snapshots in order and repeats the last one.
type fakeSnapshotter struct {
	mu    sync.Mutex
	snaps []watch.Snapshot
	calls int
}

func (f *fakeSnapshotter) Snapshot(context.Context) (watch.Snapshot, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.calls++
	i := f.calls - 1
	if i >= len(f.snaps) {
		i = len(f.snaps) - 1
	}
	return f.snaps[i], nil
}

type fakePinger struct {
	ok    bool
	rtt   time.Duration
	calls atomic.Int32
}

func (p *fakePinger) Ping(context.Context, netip.Addr, time.Duration) (time.Duration, error) {
	p.calls.Add(1)
	if p.ok {
		return p.rtt, nil
	}
	return 0, context.DeadlineExceeded
}

// probeScript decides per-target and per-role outcomes and counts calls.
type probeScript struct {
	tcpOK    map[string]bool
	dnsOK    map[string]bool
	tcpCalls atomic.Int32
	dnsCalls atomic.Int32
}

func (s *probeScript) tcp(_ context.Context, layer event.Layer, role, target string, _ time.Duration) probe.Result {
	s.tcpCalls.Add(1)
	if s.tcpOK[target] {
		return probe.Result{Layer: layer, Role: role, Proto: "tcp", Target: target, OK: true, Latency: 12 * time.Millisecond}
	}
	return probe.Result{Layer: layer, Role: role, Proto: "tcp", Target: target, Class: probe.ClassTimeout, Err: "i/o timeout"}
}

func (s *probeScript) dns(_ context.Context, role string, server netip.Addr, _ string, _ time.Duration) probe.Result {
	s.dnsCalls.Add(1)
	target := net.JoinHostPort(server.String(), "53")
	if s.dnsOK[role] {
		return probe.Result{Layer: event.LayerDNS, Role: role, Proto: "dns-udp", Target: target, OK: true, Latency: 9 * time.Millisecond}
	}
	return probe.Result{Layer: event.LayerDNS, Role: role, Proto: "dns-udp", Target: target, Class: probe.ClassTimeout, Err: "i/o timeout"}
}

var allOK = map[string]bool{
	"1.1.1.1:443":           true,
	"8.8.8.8:443":           true,
	event.RoleDNSConfigured: true,
	event.RoleDNSPublic:     true,
}

// healthySnapshot is what a working Linux laptop on 192.168.1.0/24 looks like.
func healthySnapshot() watch.Snapshot {
	return watch.Snapshot{
		At:       testAt,
		Hostname: "lab",
		Platform: "linux/amd64",
		Interfaces: []watch.Iface{{
			Name: "eth0", Index: 2, Up: true, Carrier: true,
			MAC: "00:11:22:33:44:55", MTU: 1500,
			Addrs: []string{"192.168.1.42/24", "fe80::c0de/64"},
		}},
		DefaultRoute: watch.DefaultRoute{Iface: "eth0", Gateway: "192.168.1.1", Metric: 100, HasGateway: true},
		GatewayMAC:   "aa:bb:cc:dd:ee:ff",
		GatewayNeigh: watch.NeighReachable,
		DNS:          []string{"192.168.1.1"},
	}
}

func runDoctor(t *testing.T, snap []watch.Snapshot, pingOK bool, tcp, dns map[string]bool, tweak func(*Options)) (Report, *fakePinger, *probeScript, *fakeSnapshotter) {
	t.Helper()
	fs := &fakeSnapshotter{snaps: snap}
	fp := &fakePinger{ok: pingOK, rtt: 1250 * time.Microsecond}
	ps := &probeScript{tcpOK: tcp, dnsOK: dns}
	opts := Options{
		Clock:       event.NewFake(testAt),
		Snapshotter: fs,
		Pinger:      fp,
		TCPProbe:    ps.tcp,
		DNSProbe:    ps.dns,
	}
	if tweak != nil {
		tweak(&opts)
	}
	rep, err := Run(context.Background(), opts)
	if err != nil {
		t.Fatalf("Run: %v", err)
	}
	return rep, fp, ps, fs
}

func ladderStatus(rep Report, layer string) string {
	for _, r := range rep.Ladder {
		if r.Layer == layer {
			return r.Status
		}
	}
	return ""
}

// --- the five lab faults, driven through the whole doctor pipeline ---------

func TestDoctorFaults(t *testing.T) {
	cases := []struct {
		name          string
		mutate        func(*watch.Snapshot)
		pingOK        bool
		tcpOK         map[string]bool
		dnsOK         map[string]bool
		wantLayer     string
		wantStatus    string
		wantExit      int
		wantVerdict   []string
		noExternalRun bool
	}{
		{
			name:          "cable unplugged (carrier lost)",
			mutate:        func(s *watch.Snapshot) { s.Interfaces[0].Carrier = false },
			pingOK:        true,
			wantLayer:     "link",
			wantStatus:    "broken",
			wantExit:      2,
			wantVerdict:   []string{"no carrier", "eth0"},
			noExternalRun: true,
		},
		{
			name:          "no DHCP lease (self-assigned address)",
			mutate:        func(s *watch.Snapshot) { s.Interfaces[0].Addrs = []string{"169.254.10.42/16"} },
			pingOK:        true,
			wantLayer:     "address",
			wantStatus:    "broken",
			wantExit:      2,
			wantVerdict:   []string{"DHCP failed", "169.254.10.42/16"},
			noExternalRun: true,
		},
		{
			name: "gateway unreachable at ARP level",
			mutate: func(s *watch.Snapshot) {
				s.GatewayMAC = ""
				s.GatewayNeigh = watch.NeighFailed
			},
			pingOK:        false,
			wantLayer:     "gateway",
			wantStatus:    "broken",
			wantExit:      2,
			wantVerdict:   []string{"ARP resolution failed", "192.168.1.1"},
			noExternalRun: true,
		},
		{
			name:        "upstream blackhole",
			pingOK:      true,
			tcpOK:       map[string]bool{},
			dnsOK:       map[string]bool{},
			wantLayer:   "internet",
			wantStatus:  "broken",
			wantExit:    2,
			wantVerdict: []string{"upstream", "beyond the router"},
		},
		{
			name:        "dead resolver",
			pingOK:      true,
			tcpOK:       allOK,
			dnsOK:       map[string]bool{event.RoleDNSPublic: true},
			wantLayer:   "dns",
			wantStatus:  "broken",
			wantExit:    2,
			wantVerdict: []string{"configured DNS resolver (192.168.1.1:53)", "public DNS works"},
		},
		{
			name:        "healthy",
			pingOK:      true,
			tcpOK:       allOK,
			dnsOK:       allOK,
			wantLayer:   "none",
			wantStatus:  "healthy",
			wantExit:    0,
			wantVerdict: []string{"looks healthy"},
		},
		{
			name:        "router ignores ping but network works",
			pingOK:      false,
			tcpOK:       allOK,
			dnsOK:       allOK,
			wantLayer:   "none",
			wantStatus:  "healthy",
			wantExit:    0,
			wantVerdict: []string{"does not answer pings"},
		},
		{
			name:        "one internet target blocked",
			pingOK:      true,
			tcpOK:       map[string]bool{"1.1.1.1:443": true, "8.8.8.8:443": false},
			dnsOK:       allOK,
			wantLayer:   "none",
			wantStatus:  "degraded",
			wantExit:    1,
			wantVerdict: []string{"only 1 of 2 internet targets answered", "8.8.8.8:443"},
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			snap := healthySnapshot()
			if tc.mutate != nil {
				tc.mutate(&snap)
			}
			rep, _, ps, _ := runDoctor(t, []watch.Snapshot{snap}, tc.pingOK, tc.tcpOK, tc.dnsOK, nil)

			if rep.ExitCode != tc.wantExit {
				t.Errorf("exit code = %d, want %d (verdict: %s)", rep.ExitCode, tc.wantExit, rep.Verdict.Verdict)
			}
			if rep.Verdict.BrokenLayer != tc.wantLayer {
				t.Errorf("broken_layer = %q, want %q (verdict: %s)", rep.Verdict.BrokenLayer, tc.wantLayer, rep.Verdict.Verdict)
			}
			if rep.Verdict.Status != tc.wantStatus {
				t.Errorf("status = %q, want %q", rep.Verdict.Status, tc.wantStatus)
			}
			for _, sub := range tc.wantVerdict {
				if !strings.Contains(rep.Verdict.Verdict, sub) {
					t.Errorf("verdict %q does not contain %q", rep.Verdict.Verdict, sub)
				}
			}
			if len(rep.Ladder) != 6 {
				t.Fatalf("ladder has %d rows, want 6", len(rep.Ladder))
			}
			if tc.wantStatus == "broken" {
				if got := ladderStatus(rep, tc.wantLayer); got != "broken" {
					t.Errorf("ladder row %s = %q, want broken", tc.wantLayer, got)
				}
			}
			if tc.noExternalRun && (ps.tcpCalls.Load() != 0 || ps.dnsCalls.Load() != 0) {
				t.Errorf("external probes ran (%d tcp, %d dns) although the fault is below them", ps.tcpCalls.Load(), ps.dnsCalls.Load())
			}
			if rep.ExitCode != 0 && len(rep.Verdict.RuledOut) == 0 && tc.wantLayer != "link" {
				t.Errorf("broken verdict at %s has empty ruled_out", tc.wantLayer)
			}
		})
	}
}

// --- gateway resolution edge cases ------------------------------------------

// A fresh neighbour table has no entry until some traffic forces ARP. Doctor
// pings the gateway first and reads the neighbour state afterwards.
func TestDoctorResolvesGatewayAfterPing(t *testing.T) {
	before := healthySnapshot()
	before.GatewayMAC = ""
	before.GatewayNeigh = watch.NeighUnknown
	after := healthySnapshot()
	after.GatewayMAC = "aa:bb:cc:dd:ee:ff"
	after.GatewayNeigh = watch.NeighReachable

	rep, fp, _, fs := runDoctor(t, []watch.Snapshot{before, after}, true, allOK, allOK, nil)

	if fs.calls != 2 {
		t.Errorf("snapshot calls = %d, want 2 (before and after the gateway ping)", fs.calls)
	}
	if fp.calls.Load() != 1 {
		t.Errorf("ping calls = %d, want 1", fp.calls.Load())
	}
	if got := ladderStatus(rep, "gateway"); got != "ok" {
		t.Errorf("gateway row = %q, want ok (verdict: %s)", got, rep.Verdict.Verdict)
	}
	for _, r := range rep.Ladder {
		if r.Layer == "gateway" && !strings.Contains(r.Summary, "1.2 ms") {
			t.Errorf("gateway summary = %q, want it to include the 1.2 ms ping", r.Summary)
		}
	}
}

// Without ping permission and without neighbour information the gateway is
// honestly unknown: it must not be reported as broken or as verified.
func TestDoctorGatewayUnknownWithoutData(t *testing.T) {
	snap := healthySnapshot()
	snap.GatewayMAC = ""
	snap.GatewayNeigh = watch.NeighUnknown

	rep, _, _, _ := runDoctor(t, []watch.Snapshot{snap}, false, allOK, allOK, func(o *Options) {
		o.Pinger = nil
	})

	if rep.ExitCode != 0 {
		t.Errorf("exit code = %d, want 0", rep.ExitCode)
	}
	if got := ladderStatus(rep, "gateway"); got != "unknown" {
		t.Errorf("gateway row = %q, want unknown", got)
	}
	if strings.Contains(strings.Join(rep.Verdict.RuledOut, ","), "gateway") {
		t.Errorf("gateway must not be in ruled_out when it was never verified: %v", rep.Verdict.RuledOut)
	}
}

// --- platform and input edge cases ------------------------------------------

func TestDoctorNoUsableInterface(t *testing.T) {
	snap := watch.Snapshot{At: testAt, Hostname: "lab", Platform: "linux/amd64"}
	rep, _, _, _ := runDoctor(t, []watch.Snapshot{snap}, true, allOK, allOK, nil)
	if rep.ExitCode != 2 || rep.Verdict.BrokenLayer != "link" {
		t.Fatalf("exit=%d layer=%q verdict=%q", rep.ExitCode, rep.Verdict.BrokenLayer, rep.Verdict.Verdict)
	}
	if !strings.Contains(rep.Verdict.Verdict, "No usable network interface") {
		t.Errorf("verdict = %q", rep.Verdict.Verdict)
	}
}

func TestDoctorExplicitUnknownInterfaceIsAnError(t *testing.T) {
	fs := &fakeSnapshotter{snaps: []watch.Snapshot{healthySnapshot()}}
	_, err := Run(context.Background(), Options{
		Clock:       event.NewFake(testAt),
		Snapshotter: fs,
		Iface:       "wlan9",
	})
	if err == nil || !strings.Contains(err.Error(), "wlan9") {
		t.Fatalf("err = %v, want an interface-not-found error", err)
	}
}

// On platforms where only link and address state can be read (partial
// snapshot), doctor tests what it can and does not invent a gateway or DNS.
func TestDoctorPartialPlatform(t *testing.T) {
	snap := healthySnapshot()
	snap.Partial = true
	snap.Platform = "windows/amd64"
	snap.DefaultRoute = watch.DefaultRoute{}
	snap.GatewayMAC, snap.GatewayNeigh = "", ""
	snap.DNS = nil
	snap.Notes = []string{"limited platform"}

	rep, fp, ps, _ := runDoctor(t, []watch.Snapshot{snap}, true, allOK, allOK, nil)

	if rep.ExitCode != 0 {
		t.Errorf("exit code = %d, want 0 (verdict: %s)", rep.ExitCode, rep.Verdict.Verdict)
	}
	if fp.calls.Load() != 0 {
		t.Errorf("pinger calls = %d, want 0 without a known gateway", fp.calls.Load())
	}
	if ps.tcpCalls.Load() != 2 || ps.dnsCalls.Load() != 1 {
		t.Errorf("probes: %d tcp, %d dns; want 2 and 1 (public DNS only)", ps.tcpCalls.Load(), ps.dnsCalls.Load())
	}
	if got := ladderStatus(rep, "gateway"); got != "unknown" {
		t.Errorf("gateway row = %q, want unknown", got)
	}
	if got := ladderStatus(rep, "dns"); got != "ok" {
		t.Errorf("dns row = %q, want ok", got)
	}
	if len(rep.Notes) == 0 {
		t.Error("partial snapshot notes were dropped from the report")
	}
	if strings.Contains(strings.Join(rep.Verdict.RuledOut, ","), "gateway") {
		t.Errorf("gateway must not be ruled out on a partial snapshot: %v", rep.Verdict.RuledOut)
	}
}

func TestDoctorNoICMPFlagSkipsPing(t *testing.T) {
	rep, fp, _, _ := runDoctor(t, []watch.Snapshot{healthySnapshot()}, true, allOK, allOK, func(o *Options) {
		o.NoICMP = true
	})
	if fp.calls.Load() != 0 {
		t.Errorf("ping calls = %d, want 0 with NoICMP", fp.calls.Load())
	}
	if rep.ExitCode != 0 {
		t.Errorf("exit = %d, want 0", rep.ExitCode)
	}
	// No ping means no positive gateway liveness signal; with upstream dead
	// the confidence must drop to medium.
	rep2, _, _, _ := runDoctor(t, []watch.Snapshot{healthySnapshot()}, true, map[string]bool{}, map[string]bool{}, func(o *Options) {
		o.NoICMP = true
	})
	if rep2.Verdict.Confidence != "medium" {
		t.Errorf("confidence = %q, want medium without gateway ping", rep2.Verdict.Confidence)
	}
}

func TestDoctorManyTargetsDoNotDeadlock(t *testing.T) {
	many := map[string]bool{}
	targets := make([]string, 0, 24)
	for i := 0; i < 24; i++ {
		target := "10.0.0." + itoa(i+1) + ":443"
		targets = append(targets, target)
		many[target] = true
	}
	done := make(chan struct{})
	go func() {
		defer close(done)
		runDoctor(t, []watch.Snapshot{healthySnapshot()}, true, many, allOK, func(o *Options) {
			o.InternetTargets = targets
			o.Timeout = 10 * time.Millisecond
		})
	}()
	select {
	case <-done:
	case <-time.After(5 * time.Second):
		t.Fatal("doctor deadlocked with more targets than the probe channel buffer")
	}
}

func itoa(n int) string {
	if n == 0 {
		return "0"
	}
	var b [4]byte
	i := len(b)
	for n > 0 {
		i--
		b[i] = byte('0' + n%10)
		n /= 10
	}
	return string(b[i:])
}

// --- determinism ------------------------------------------------------------

func TestDoctorJSONIsDeterministic(t *testing.T) {
	run := func() []byte {
		rep, _, _, _ := runDoctor(t, []watch.Snapshot{healthySnapshot()}, true, allOK, allOK, nil)
		b, err := json.Marshal(rep)
		if err != nil {
			t.Fatalf("marshal: %v", err)
		}
		return b
	}
	a, b := run(), run()
	if string(a) != string(b) {
		t.Fatalf("two identical runs produced different JSON:\n%s\n%s", a, b)
	}
	var decoded Report
	if err := json.Unmarshal(a, &decoded); err != nil {
		t.Fatalf("report JSON does not decode: %v", err)
	}
	if decoded.Schema != ReportSchema {
		t.Errorf("schema = %q, want %q", decoded.Schema, ReportSchema)
	}
	if decoded.Verdict.Verdict == "" || decoded.ExitCode != 0 {
		t.Errorf("decoded report lost verdict fields: %+v", decoded)
	}
}

func TestRenderTextContainsTheEssentials(t *testing.T) {
	rep, _, _, _ := runDoctor(t, []watch.Snapshot{healthySnapshot()}, true, map[string]bool{}, map[string]bool{}, nil)
	var sb strings.Builder
	if err := RenderText(&sb, rep, "v0.1.0-test"); err != nil {
		t.Fatalf("render: %v", err)
	}
	out := sb.String()
	for _, want := range []string{"LastGasp doctor v0.1.0-test", "LINK", "INTERNET", "VERDICT", "broken at internet", "exit code", "upstream"} {
		if !strings.Contains(out, want) {
			t.Errorf("text output missing %q\n%s", want, out)
		}
	}
}
