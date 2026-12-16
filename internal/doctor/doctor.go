// Package doctor wires the live network to the pure diagnosis rules.
//
// It reads one snapshot, probes the path, emits Events, and hands the events
// to diagnose.Evaluate. The live path and the golden replay tests converge on
// the same events, so a verdict produced here is exactly what replay produces
// from the stored timeline.
package doctor

import (
	"context"
	"fmt"
	"net/netip"
	"sort"
	"sync"
	"time"

	"github.com/lanpus/lastgasp/internal/diagnose"
	"github.com/lanpus/lastgasp/internal/event"
	"github.com/lanpus/lastgasp/internal/probe"
	"github.com/lanpus/lastgasp/internal/watch"
)

// ReportSchema tags the JSON document emitted by `lastgasp doctor --json`.
const ReportSchema = "lastgasp.report.v1"

// Options configures one doctor run. Zero values pick the documented defaults.
type Options struct {
	Iface           string
	Timeout         time.Duration
	InternetTargets []string
	PublicResolver  string
	DNSName         string
	NoICMP          bool
	Clock           event.Clock
	Snapshotter     watch.Snapshotter
	Pinger          probe.Pinger

	// Injectable network probes. nil means the real probe.TCP / probe.DNS.
	// Tests replace them to simulate faults without touching the network.
	TCPProbe func(ctx context.Context, layer event.Layer, role, target string, timeout time.Duration) probe.Result
	DNSProbe func(ctx context.Context, role string, server netip.Addr, name string, timeout time.Duration) probe.Result
}

// Report is everything one doctor run found: the verdict, the ladder that
// visualises it, and the context needed to read it.
type Report struct {
	Schema    string           `json:"schema"`
	At        time.Time        `json:"at"`
	Host      string           `json:"host,omitempty"`
	Platform  string           `json:"platform,omitempty"`
	Interface string           `json:"interface,omitempty"`
	Gateway   string           `json:"gateway,omitempty"`
	Verdict   diagnose.Verdict `json:"verdict"`
	Ladder    []diagnose.Row   `json:"ladder"`
	ExitCode  int              `json:"exit_code"`
	Notes     []string         `json:"notes,omitempty"`
}

func (o *Options) applyDefaults() {
	if o.Clock == nil {
		o.Clock = event.Real{}
	}
	if o.Timeout <= 0 {
		o.Timeout = 4 * time.Second
	}
	if len(o.InternetTargets) == 0 {
		o.InternetTargets = append([]string{}, probe.DefaultInternetTargets...)
	}
	if o.PublicResolver == "" {
		o.PublicResolver = probe.DefaultPublicResolver
	}
	if o.DNSName == "" {
		o.DNSName = probe.DefaultDNSName
	}
	if o.TCPProbe == nil {
		o.TCPProbe = probe.TCP
	}
	if o.DNSProbe == nil {
		o.DNSProbe = probe.DNS
	}
}

// Run performs one health check. The returned error is reserved for problems
// that prevent a check from happening at all (no snapshot possible, unknown
// explicit interface); a broken network is a successful run with a broken
// verdict.
func Run(ctx context.Context, opts Options) (Report, error) {
	opts.applyDefaults()
	if opts.Snapshotter == nil {
		return Report{}, fmt.Errorf("doctor: no snapshotter configured")
	}
	snap, err := opts.Snapshotter.Snapshot(ctx)
	if err != nil {
		return Report{}, fmt.Errorf("read host network state: %w", err)
	}
	clock := opts.Clock
	if snap.At.IsZero() {
		snap.At = clock.Now()
	}

	r := Report{
		Schema:   ReportSchema,
		At:       snap.At,
		Host:     snap.Hostname,
		Platform: snap.Platform,
		Notes:    append([]string{}, snap.Notes...),
	}

	var events []event.Event
	ifc := snap.Active(opts.Iface)
	if opts.Iface != "" && ifc == nil {
		return Report{}, fmt.Errorf("interface %q not found", opts.Iface)
	}
	ifaceName := ""
	if ifc != nil {
		ifaceName = ifc.Name
	}
	r.Interface = ifaceName
	emit := func(layer event.Layer, kind string, data map[string]any) {
		events = append(events, event.New(clock.Now(), ifaceName, layer, kind, data))
	}

	// --- Layer 1 and 2: link and address, straight from the snapshot. ---
	linkOK := false
	if ifc == nil {
		emit(event.LayerLink, event.KindLinkState, map[string]any{"up": false, "carrier": false})
	} else {
		emit(event.LayerLink, event.KindLinkState, map[string]any{"up": ifc.Up, "carrier": ifc.Carrier})
		linkOK = ifc.Up && ifc.Carrier
		usable, linkLocal := watch.ClassifyAddrs(*ifc)
		emit(event.LayerAddress, event.KindAddressState, map[string]any{"usable": usable, "link_local": linkLocal})
	}

	// Stop here when nothing above the link/address layer can be tested.
	if !linkOK || ifc == nil {
		return finish(r, events), nil
	}
	usable, _ := watch.ClassifyAddrs(*ifc)
	if len(usable) == 0 {
		return finish(r, events), nil
	}

	// --- Gateway: optional ICMP echo, then resolve its neighbour entry. ---
	gw := snap.Gateway()
	var gwPing *probe.Result
	if gw.IsValid() {
		r.Gateway = gw.String()
		if opts.Pinger != nil && !opts.NoICMP {
			res := probe.ICMP(ctx, opts.Pinger, event.LayerGateway, event.RoleGateway, gw, opts.Timeout)
			gwPing = &res
			events = append(events, res.Event(clock.Now(), ifaceName))
		}

		// The gateway state is read after the ping, because the ping (or any
		// traffic) is what makes the kernel resolve ARP in the first place.
		gwMAC, gwNeigh := snap.GatewayMAC, snap.GatewayNeigh
		if snap2, err := opts.Snapshotter.Snapshot(ctx); err == nil {
			gwMAC, gwNeigh = snap2.GatewayMAC, snap2.GatewayNeigh
		}
		if resolved, known := gatewayResolution(gwMAC, gwNeigh, gwPing); known {
			emit(event.LayerGateway, event.KindGatewayState, map[string]any{
				"ip":       gw.String(),
				"mac":      gwMAC,
				"neigh":    gwNeigh,
				"resolved": resolved,
			})
		}
	}

	// A gateway that is definitely unreachable makes the external probes
	// pointless; everything beyond would only add timeouts to the report.
	if gatewayDefinitelyDown(events) {
		return finish(r, events), nil
	}

	// --- Internet and DNS: all probes run concurrently under one deadline. ---
	events = append(events, runExternalProbes(ctx, snap, opts, clock, ifaceName)...)
	return finish(r, events), nil
}

func runExternalProbes(ctx context.Context, snap watch.Snapshot, opts Options, clock event.Clock, iface string) []event.Event {
	const slots = 8
	ch := make(chan event.Event, slots)
	var wg sync.WaitGroup

	for _, target := range opts.InternetTargets {
		target := target
		wg.Add(1)
		go func() {
			defer wg.Done()
			res := opts.TCPProbe(ctx, event.LayerInternet, event.RoleInternet, target, opts.Timeout)
			ch <- res.Event(clock.Now(), iface)
		}()
	}

	if pub, ok := probe.ParseAddr(opts.PublicResolver); ok {
		wg.Add(1)
		go func() {
			defer wg.Done()
			res := opts.DNSProbe(ctx, event.RoleDNSPublic, pub, opts.DNSName, opts.Timeout)
			ch <- res.Event(clock.Now(), iface)
		}()
	}

	// The configured resolver is the first nameserver the host uses. On a
	// partial platform snapshot (DNS not readable) this probe is skipped and
	// the ladder says "not tested" rather than guessing.
	if len(snap.DNS) > 0 {
		if cfg, ok := probe.ParseAddr(snap.DNS[0]); ok {
			wg.Add(1)
			go func() {
				defer wg.Done()
				res := opts.DNSProbe(ctx, event.RoleDNSConfigured, cfg, opts.DNSName, opts.Timeout)
				ch <- res.Event(clock.Now(), iface)
			}()
		}
	}

	// Close once every goroutine is done, and drain concurrently: the channel
	// has a fixed buffer, so waiting before reading would deadlock whenever
	// the caller configures more targets than the buffer holds.
	go func() {
		wg.Wait()
		close(ch)
	}()
	out := make([]event.Event, 0, len(opts.InternetTargets)+2)
	for e := range ch {
		out = append(out, e)
	}
	return out
}

// gatewayResolution combines the neighbour entry and the ping outcome into
// "resolved / not resolved / unknown". Unknown is a real answer: a fresh
// neighbour table with no ping permission says nothing about the gateway.
func gatewayResolution(mac, neigh string, ping *probe.Result) (resolved, known bool) {
	switch neigh {
	case watch.NeighFailed, watch.NeighIncomplete:
		return false, true
	case watch.NeighReachable, watch.NeighStale, watch.NeighDelay, watch.NeighProbe, watch.NeighPermanent:
		return true, true
	}
	if mac != "" {
		return true, true
	}
	if ping != nil && ping.OK {
		return true, true
	}
	return false, false
}

func gatewayDefinitelyDown(events []event.Event) bool {
	for _, e := range events {
		if e.Kind == event.KindGatewayState && !e.Bool("resolved") {
			return true
		}
	}
	return false
}

// finish makes event order deterministic (important for byte-identical
// reports and replay), then runs the pure rules and the ladder.
func finish(r Report, events []event.Event) Report {
	sort.SliceStable(events, func(i, j int) bool {
		a, b := events[i], events[j]
		if !a.At.Equal(b.At) {
			return a.At.Before(b.At)
		}
		if a.Layer != b.Layer {
			return a.Layer < b.Layer
		}
		if a.Kind != b.Kind {
			return a.Kind < b.Kind
		}
		if a.Str("role") != b.Str("role") {
			return a.Str("role") < b.Str("role")
		}
		return a.Str("target") < b.Str("target")
	})
	r.Verdict = diagnose.Evaluate(events)
	r.Ladder = diagnose.Ladder(events)
	r.ExitCode = r.Verdict.ExitCode()
	return r
}
