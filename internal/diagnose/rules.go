package diagnose

import (
	"fmt"
	"net/netip"
	"sort"
	"strings"
	"time"

	"github.com/lanpus/lastgasp/internal/event"
)

// obs is the parsed view of an event stream. Rules read only this.
type obs struct {
	first, last time.Time

	linkKnown bool
	linkUp    bool
	carrier   bool
	iface     string

	wifiKnown      bool
	wifiAssociated bool
	wifiSSID       string

	addrKnown bool
	usable    []string
	linkLocal []string

	dhcpNAK        bool
	dhcpNAKServer  string
	dhcpNAKAddress string
	dhcpLastState  string
	addrChanged    bool
	addrChangedAt  time.Time
	addrChangedOld string
	addrChangedNew string

	gwKnown      bool
	gwIP         string
	gwMAC        string
	gwNeigh      string
	gwResolved   bool
	gwMACChanged bool
	gwOldMAC     string
	gwNewMAC     string

	gapKind   string // suspend | clock_step | coverage_gap
	gapAt     time.Time
	gapReason string

	probes []probeObs
}

type probeObs struct {
	at        time.Time
	layer     event.Layer
	role      string
	proto     string
	target    string
	family    string // ipv4 | ipv6 | ""
	ok        bool
	class     string
	latencyMs float64
	errText   string
}

func observe(events []event.Event) obs {
	var o obs
	gwMACByIP := map[string]string{}
	lastGWIP := ""
	for _, e := range events {
		if !e.At.IsZero() {
			if o.first.IsZero() || e.At.Before(o.first) {
				o.first = e.At
			}
			if o.last.IsZero() || e.At.After(o.last) {
				o.last = e.At
			}
		}
		switch e.Kind {
		case event.KindLinkState:
			o.linkKnown = true
			o.iface = e.Iface
			o.linkUp = e.Bool("up")
			o.carrier = e.Bool("carrier")
		case event.KindWifiChange:
			o.wifiKnown = true
			o.wifiSSID = e.Str("ssid")
			o.wifiAssociated = o.wifiSSID != ""
		case event.KindAddressState:
			o.addrKnown = true
			o.usable = strSlice(e, "usable")
			o.linkLocal = strSlice(e, "link_local")
		case event.KindDHCPNAK:
			o.dhcpNAK = true
			o.dhcpNAKServer = e.Str("server")
			o.dhcpNAKAddress = e.Str("address")
		case event.KindDHCPLease:
			state := e.Str("state")
			if state != "" {
				o.dhcpLastState = state
			}
			if e.Bool("changed") {
				o.addrChanged = true
				o.addrChangedAt = e.At
				o.addrChangedOld = e.Str("previous")
				o.addrChangedNew = e.Str("address")
			}
		case event.KindGatewayState:
			o.gwKnown = true
			o.gwIP = e.Str("ip")
			o.gwMAC = e.Str("mac")
			o.gwNeigh = e.Str("neigh")
			o.gwResolved = e.Bool("resolved")
			if o.gwIP != lastGWIP {
				lastGWIP = o.gwIP
				o.gwMACChanged = false
				o.gwOldMAC, o.gwNewMAC = "", ""
			}
			if o.gwIP != "" && o.gwMAC != "" {
				if prev, ok := gwMACByIP[o.gwIP]; ok && prev != o.gwMAC {
					o.gwMACChanged = true
					o.gwOldMAC, o.gwNewMAC = prev, o.gwMAC
				}
				gwMACByIP[o.gwIP] = o.gwMAC
			}
		case event.KindSuspend:
			o.gapKind, o.gapAt = "suspend", e.At
			o.gapReason = e.Str("reason")
		case event.KindClockStep:
			o.gapKind, o.gapAt = "clock_step", e.At
			o.gapReason = e.Str("direction")
		case event.KindCoverageGap:
			o.gapKind, o.gapAt = "coverage_gap", e.At
			o.gapReason = e.Str("reason")
		case event.KindProbeOK, event.KindProbeFail:
			o.probes = append(o.probes, probeObs{
				at:        e.At,
				layer:     e.Layer,
				role:      e.Str("role"),
				proto:     e.Str("proto"),
				target:    e.Str("target"),
				family:    targetFamily(e.Str("target")),
				ok:        e.Kind == event.KindProbeOK,
				class:     e.Str("class"),
				latencyMs: e.Float("latency_ms"),
				errText:   e.Str("error"),
			})
		}
	}
	return o
}

// targetFamily classifies a probe target as IPv4 or IPv6 for the single-stack
// rule. Targets may be bare IPs (ICMP, DNS) or host:port / [v6]:port.
func targetFamily(target string) string {
	if target == "" {
		return ""
	}
	candidates := []string{target}
	if host, _, err := splitHostPortLoose(target); err == nil && host != "" {
		candidates = append(candidates, host)
	}
	for _, c := range candidates {
		c = strings.Trim(c, "[]")
		if addr, err := netip.ParseAddr(c); err == nil {
			if addr.Is4() {
				return "ipv4"
			}
			return "ipv6"
		}
	}
	return ""
}

func splitHostPortLoose(s string) (host, port string, err error) {
	i := strings.LastIndex(s, ":")
	if i <= 0 || i == len(s)-1 {
		return "", "", fmt.Errorf("no port")
	}
	return s[:i], s[i+1:], nil
}

// dhcpLeaseLost reports whether the last DHCP lease event says the machine
// holds no lease (expired, or requests went unanswered).
func (o obs) dhcpLeaseLost() bool {
	switch o.dhcpLastState {
	case "expired", "unanswered", "failed", "lost":
		return true
	}
	return false
}

func strSlice(e event.Event, key string) []string {
	v, ok := e.Data[key]
	if !ok {
		return nil
	}
	switch s := v.(type) {
	case []string:
		return s
	case []any:
		out := make([]string, 0, len(s))
		for _, item := range s {
			if str, ok := item.(string); ok {
				out = append(out, str)
			}
		}
		return out
	default:
		return nil
	}
}

func (o obs) probesFor(layer event.Layer, role string) []probeObs {
	var out []probeObs
	for _, p := range o.probes {
		if p.layer != layer {
			continue
		}
		if role != "" && p.role != role {
			continue
		}
		out = append(out, p)
	}
	return out
}

type probeSummary struct {
	total         int
	ok            int
	targets       []string
	failedTargets []string
	classes       []string
	okMs          []float64
	avgMs         float64
}

func (s probeSummary) failed() bool { return s.total > 0 && s.ok == 0 }

func summarize(ps []probeObs) probeSummary {
	var s probeSummary
	var latSum float64
	for _, p := range ps {
		s.total++
		if !contains(s.targets, p.target) {
			s.targets = append(s.targets, p.target)
		}
		if p.ok {
			s.ok++
			latSum += p.latencyMs
			s.okMs = append(s.okMs, p.latencyMs)
			continue
		}
		if !contains(s.failedTargets, p.target) {
			s.failedTargets = append(s.failedTargets, p.target)
		}
		if p.class != "" && !contains(s.classes, p.class) {
			s.classes = append(s.classes, p.class)
		}
	}
	if s.ok > 0 {
		s.avgMs = latSum / float64(s.ok)
	}
	return s
}

// splitStack reports a single-stack fault among probes: one address family
// answered every probe while the other family failed every probe.
func splitStack(ps []probeObs) (works, broken, okTarget, badTarget, badClass string, ok bool) {
	type famStat struct {
		total int
		ok    int
		okT   string
		badT  string
		class string
	}
	stats := map[string]*famStat{}
	for _, p := range ps {
		if p.family == "" {
			continue
		}
		st := stats[p.family]
		if st == nil {
			st = &famStat{}
			stats[p.family] = st
		}
		st.total++
		if p.ok {
			st.ok++
			if st.okT == "" {
				st.okT = p.target
			}
		} else {
			if st.badT == "" {
				st.badT = p.target
			}
			if st.class == "" {
				st.class = p.class
			}
		}
	}
	v4, v6 := stats["ipv4"], stats["ipv6"]
	if v4 == nil || v6 == nil || v4.total == 0 || v6.total == 0 {
		return "", "", "", "", "", false
	}
	switch {
	case v4.ok == v4.total && v6.ok == 0:
		return "IPv4", "IPv6", v4.okT, v6.badT, v6.class, true
	case v6.ok == v6.total && v4.ok == 0:
		return "IPv6", "IPv4", v6.okT, v4.badT, v4.class, true
	}
	return "", "", "", "", "", false
}

func contains(list []string, s string) bool {
	for _, v := range list {
		if v == s {
			return true
		}
	}
	return false
}

func (v Verdict) done(o obs, events []event.Event) Verdict {
	v.finalize(o, events)
	return v
}

// Evaluate walks up the ladder and stops at the lowest broken layer.
//
// The order is fixed: coverage, link, address, gateway, internet, DNS, app. A
// layer is only called broken when the evidence supports it; when the evidence
// is missing the verdict is "unknown" rather than a guess. When several layers
// fail at once the lowest one is named and the layers below it are listed as
// ruled out; the layers above it are unverified rather than ruled out.
func Evaluate(events []event.Event) Verdict {
	o := observe(events)
	return evaluate(o, events)
}

// EvaluateIncident recomputes the verdict for one incident whose outage ran
// from startedAt to endedAt, using the same rules as Evaluate. The evidence
// may include context events from before the incident (state snapshots) and
// recovery probes after endedAt; only the incident bounds are overridden.
func EvaluateIncident(events []event.Event, startedAt, endedAt time.Time) Verdict {
	sorted := SortEvents(events)
	o := observe(sorted)
	// A lifecycle gap only taints an incident it overlaps. The daemon writes a
	// "daemon restarted" coverage gap at the moment it starts watching; it
	// marks the hole before this run, not a hole in an incident that opens
	// after it. The live detector never sees that restart gap (it is written
	// straight to the store), so a replay that read it back from the events
	// table would call the incident unknown while the stored verdict says
	// broken. A gap at or after startedAt still wins: that is what closes a
	// stale incident as unknown when the daemon restarts mid-outage.
	if !startedAt.IsZero() && !o.gapAt.IsZero() && o.gapAt.Before(startedAt) {
		o.gapKind, o.gapAt = "", time.Time{}
	}
	v := evaluate(o, sorted)
	if !startedAt.IsZero() {
		v.StartedAt = startedAt
	}
	if !endedAt.IsZero() {
		v.EndedAt = endedAt
	}
	if d := v.EndedAt.Sub(v.StartedAt); d > 0 {
		v.DurationS = d.Seconds()
	} else {
		v.DurationS = 0
	}
	return v
}

// SortEvents returns events in the canonical order (event.Less) so a verdict
// computed live and one recomputed from stored rows see the same last-writer
// ordering.
func SortEvents(events []event.Event) []event.Event {
	out := make([]event.Event, len(events))
	copy(out, events)
	sort.SliceStable(out, func(i, j int) bool {
		return event.Less(out[i], out[j])
	})
	return out
}

func evaluate(o obs, events []event.Event) Verdict {
	v := Verdict{}

	// --- Coverage / lifecycle -----------------------------------------
	// A suspend, a clock step or a recorder gap means the timeline cannot
	// prove whether anything recovered. Never report healthy or recovered
	// over a window that was not observed.
	if o.gapKind != "" {
		v.Status, v.BrokenLayer, v.Confidence = StatusUnknown, BrokenUnknown, Low
		v.CoverageGap = true
		switch o.gapKind {
		case "suspend":
			v.Verdict = "The machine was suspended while this window was open, so the network state during the gap is unknown. It is not counted as recovered."
			v.NextStep = "No action needed if the network works now; the gap stays marked as unknown in the timeline."
		case "clock_step":
			v.Verdict = "The system clock stepped while this window was open, so the timeline cannot prove whether the network recovered. The outcome is unknown, not recovered."
			v.NextStep = "No action needed if the network works now; the gap stays marked as unknown in the timeline."
		default:
			v.Verdict = "The recorder was not watching during this window, so whether the network was healthy or recovered is unknown."
			v.NextStep = "No action needed if the network works now; the gap stays marked as unknown in the timeline."
		}
		return v.done(o, events)
	}

	// --- Link ---------------------------------------------------------
	if !o.linkKnown {
		v.Status, v.BrokenLayer, v.Confidence = StatusUnknown, BrokenUnknown, Low
		v.Verdict = "The link state could not be determined, so no verdict can be given."
		v.NextStep = "Run doctor on Linux as a user allowed to read interface state."
		return v.done(o, events)
	}
	if !o.linkUp || !o.carrier {
		v.Status, v.BrokenLayer, v.Confidence = StatusBroken, event.LayerLink.String(), High
		if o.iface == "" {
			v.Verdict = "No usable network interface was found on this machine."
			v.NextStep = "Connect an adapter, or check that an interface is up (ip link)."
		} else if !o.linkUp {
			v.Verdict = fmt.Sprintf("Interface %s is down (administratively down).", o.iface)
			v.NextStep = "Bring the interface up, or connect a different adapter."
		} else {
			v.Verdict = fmt.Sprintf("The network link is down: %s has no carrier.", o.iface)
			v.NextStep = "Check the cable or port, or reconnect to Wi-Fi."
		}
		return v.done(o, events)
	}
	if o.wifiKnown && !o.wifiAssociated {
		v.Status, v.BrokenLayer, v.Confidence = StatusBroken, event.LayerLink.String(), High
		v.Verdict = fmt.Sprintf("Wi-Fi on %s is disassociated from the access point (no SSID). The wireless link is down.", o.iface)
		v.NextStep = "Reconnect to Wi-Fi or check that the access point is in range."
		return v.done(o, events)
	}
	ruled := []string{"link"}

	// --- Address ------------------------------------------------------
	if !o.addrKnown {
		v.Status, v.BrokenLayer, v.Confidence = StatusUnknown, BrokenUnknown, Low
		v.Verdict = "The link is up, but the address state could not be determined."
		v.RuledOut = ruled
		v.NextStep = "Run doctor on Linux to read interface addresses."
		return v.done(o, events)
	}
	if o.dhcpNAK {
		v.Status, v.BrokenLayer, v.Confidence = StatusBroken, event.LayerAddress.String(), High
		server := ""
		if o.dhcpNAKServer != "" {
			server = " (" + o.dhcpNAKServer + ")"
		}
		v.Verdict = fmt.Sprintf("DHCP NAK: the DHCP server%s refused the lease request. The address is a lease problem, most likely a stale reservation, a rogue DHCP server, or an exhausted scope.", server)
		v.NextStep = "Release and renew the lease (for example dhclient -r && dhclient), or check the DHCP server's scope and reservations."
		v.RuledOut = append([]string{}, ruled...)
		return v.done(o, events)
	}
	if len(o.usable) == 0 {
		v.Status, v.BrokenLayer, v.Confidence = StatusBroken, event.LayerAddress.String(), High
		switch {
		case len(o.linkLocal) > 0:
			v.Verdict = fmt.Sprintf("DHCP failed: the machine has only a self-assigned address (%s).", strings.Join(o.linkLocal, ", "))
			v.NextStep = "Check that DHCP is enabled on the router, or set a static address."
		case o.dhcpLeaseLost():
			v.Verdict = fmt.Sprintf("DHCP server not answering: %s has the link up but no lease (the lease is %s, so DHCP requests went unanswered).", o.iface, o.dhcpLastState)
			v.NextStep = "Check that the DHCP service on the router is enabled and reachable on the local network, or set a static address."
		default:
			v.Verdict = fmt.Sprintf("Interface %s has no usable IP address.", o.iface)
			v.NextStep = "Renew the DHCP lease, or check the router's DHCP service."
		}
		v.RuledOut = ruled
		return v.done(o, events)
	}
	if o.addrChanged {
		v.Status, v.BrokenLayer, v.Confidence = StatusBroken, event.LayerAddress.String(), Medium
		from, to := o.addrChangedOld, o.addrChangedNew
		if from == "" || to == "" {
			v.Verdict = "The IP address changed just before the failure. That is most likely a lease problem (a short lease, a second DHCP server, or a conflicting static address)."
		} else {
			v.Verdict = fmt.Sprintf("The IP address changed from %s to %s just before the failure. That is most likely a lease problem (a short lease, a second DHCP server, or a conflicting static address).", from, to)
		}
		v.NextStep = "Check the DHCP lease time and whether another DHCP server or static address is handing out the same address."
		v.RuledOut = append([]string{}, ruled...)
		return v.done(o, events)
	}
	ruled = append(ruled, "address")

	internet := summarize(o.probesFor(event.LayerInternet, ""))
	gwICMP := summarize(o.probesFor(event.LayerGateway, ""))
	cfg := summarize(o.probesFor(event.LayerDNS, event.RoleDNSConfigured))
	pub := summarize(o.probesFor(event.LayerDNS, event.RoleDNSPublic))
	app := summarize(o.probesFor(event.LayerApp, ""))
	gwKnown := o.gwKnown && o.gwIP != ""
	gwVerified := false

	// Something answered beyond the router. Used to tell "the router is dead"
	// apart from "the router only ignores pings".
	beyondWorks := internet.ok > 0 || cfg.ok > 0 || pub.ok > 0
	testedBeyond := internet.total > 0 || cfg.total > 0 || pub.total > 0

	// --- Gateway ------------------------------------------------------
	if gwKnown {
		if o.gwMACChanged {
			v.Status, v.BrokenLayer, v.Confidence = StatusBroken, event.LayerGateway.String(), Medium
			v.Verdict = fmt.Sprintf("The gateway MAC for %s changed from %s to %s. This is most likely an IP conflict, a router failover, or ARP spoofing on the local network.", o.gwIP, o.gwOldMAC, o.gwNewMAC)
			v.NextStep = fmt.Sprintf("Check whether the router was replaced or failed over; if not, check for another device using %s or ARP spoofing.", o.gwIP)
			v.RuledOut = append([]string{}, ruled...)
			return v.done(o, events)
		}
		if !o.gwResolved {
			v.Status, v.BrokenLayer, v.Confidence = StatusBroken, event.LayerGateway.String(), High
			v.Verdict = fmt.Sprintf("The gateway %s did not answer on the local network (ARP resolution failed). The local network or the router is most likely down.", o.gwIP)
			v.NextStep = "Check that the router is powered and connected to this machine, and that Wi-Fi is associated with the right network."
			v.RuledOut = append([]string{}, ruled...)
			return v.done(o, events)
		}
		if gwICMP.failed() {
			// Router ignores ping and nothing beyond it works: most likely the router.
			if testedBeyond && !beyondWorks {
				v.Status, v.BrokenLayer, v.Confidence = StatusBroken, event.LayerGateway.String(), Medium
				v.Verdict = fmt.Sprintf("The gateway %s stopped answering pings and nothing beyond it is reachable. The local network or the router is most likely down.", o.gwIP)
				v.NextStep = "Check that the router is powered and connected to this machine."
				v.RuledOut = append([]string{}, ruled...)
				return v.done(o, events)
			}
			if !testedBeyond {
				v.Status, v.BrokenLayer, v.Confidence = StatusUnknown, BrokenUnknown, Low
				v.Verdict = fmt.Sprintf("The gateway %s did not answer pings, and nothing beyond it was tested, so the path is unverified.", o.gwIP)
				v.NextStep = "Run again with internet and DNS probes enabled."
				v.RuledOut = append([]string{}, ruled...)
				return v.done(o, events)
			}
		}
		gwVerified = true
		ruled = append(ruled, "gateway")
	}

	// --- Internet -----------------------------------------------------
	// One address family fully working while the other fully fails is a
	// single-stack fault, even though some internet probes succeed.
	if internet.total > 0 {
		if works, broken, okT, badT, badClass, ok := splitStack(o.probesFor(event.LayerInternet, "")); ok {
			v.Status, v.BrokenLayer, v.Confidence = StatusBroken, event.LayerInternet.String(), High
			v.RuledOut = append([]string{}, ruled...)
			class := ""
			if badClass != "" {
				class = " (" + badClass + ")"
			}
			v.Verdict = fmt.Sprintf("%s works but %s does not: %s answered while %s failed%s. This is most likely a single-stack fault at the router or with the ISP.", works, broken, okT, badT, class)
			v.NextStep = fmt.Sprintf("Check whether %s is enabled on the router (or %s, if %s works) and test both stacks from another device.", broken, works, broken)
			return v.done(o, events)
		}
	}
	if internet.total > 0 && internet.ok == 0 {
		v.Status, v.BrokenLayer = StatusBroken, event.LayerInternet.String()
		v.RuledOut = append([]string{}, ruled...)

		// A resolver beyond the router answered. "Everything beyond the router
		// stopped answering" would then be a lie: this is selective blocking
		// (for example TCP 443 filtered) or unreachable targets, not a full
		// upstream outage.
		if beyondWorks {
			v.Confidence = Medium
			v.RuledOut = append(v.RuledOut, "dns")
			v.Verdict = "The internet targets did not answer, but a DNS server beyond the router did. Something beyond the router still works, so this is most likely selective blocking (for example TCP 443 filtered) or the chosen targets being unreachable, not a full upstream outage."
			v.NextStep = "Try the default targets, or test the failed target from another network to compare."
			return v.done(o, events)
		}

		v.Confidence = Medium
		if gwVerified && gwICMP.ok > 0 {
			v.Confidence = High
		}
		v.Verdict = "Everything beyond the router stopped answering. The problem was most likely upstream (ISP or modem WAN side)."
		v.NextStep = fmt.Sprintf("Check the router's WAN light or its log around %s UTC.", o.last.UTC().Format("15:04"))
		return v.done(o, events)
	}

	// --- DNS ----------------------------------------------------------
	dnsRuled := append([]string{}, ruled...)
	if internet.ok > 0 {
		dnsRuled = append(dnsRuled, "internet")
	}
	if cfg.failed() {
		cfgTargets := strings.Join(cfg.targets, ", ")
		v.BrokenLayer = event.LayerDNS.String()
		v.Status = StatusBroken
		switch {
		case pub.total > 0 && pub.ok > 0:
			v.Confidence = High
			v.Verdict = fmt.Sprintf("Your configured DNS resolver (%s) is not answering, but public DNS works. The problem is most likely your DNS resolver.", cfgTargets)
			v.NextStep = "Use a public resolver (1.1.1.1 or 8.8.8.8) on the router or on this machine, then check again."
		case pub.total > 0 && pub.failed():
			v.Confidence = Medium
			v.Verdict = "Both the configured resolver and a public resolver failed while IP connectivity works. DNS resolution is failing; the cause is most likely local (firewall or the router's DNS forwarding)."
			v.NextStep = "Check local firewall rules for UDP/TCP port 53 and the router's DNS settings."
		default:
			v.Confidence = Medium
			v.Verdict = fmt.Sprintf("Your configured DNS resolver (%s) is not answering. No public resolver was tested to compare against, so this is most likely your DNS resolver.", cfgTargets)
			v.NextStep = "Check the DNS server address on the router or on this machine."
		}
		v.RuledOut = dnsRuled
		return v.done(o, events)
	}

	// --- Degraded internet, but other targets work --------------------
	if internet.total > 1 && internet.ok > 0 && internet.ok < internet.total {
		v.Status, v.BrokenLayer, v.Confidence = StatusDegraded, BrokenNone, Medium
		v.RuledOut = append([]string{}, ruled...)
		v.Verdict = fmt.Sprintf("The network is up, but only %d of %d internet targets answered: %s did not answer (%s). This is degraded, not an outage; the remote target or a firewall may be blocking it.",
			internet.ok, internet.total, strings.Join(internet.failedTargets, ", "), strings.Join(internet.classes, ", "))
		v.NextStep = "No action needed unless real traffic fails; test the failed target from another network to compare."
		return v.done(o, events)
	}

	// --- App ----------------------------------------------------------
	appRuled := append([]string{}, ruled...)
	if internet.ok > 0 {
		appRuled = append(appRuled, "internet")
	}
	if cfg.ok > 0 || pub.ok > 0 {
		appRuled = append(appRuled, "dns")
	}
	if app.total > 0 {
		switch {
		case app.ok == 0:
			v.Status, v.BrokenLayer = StatusBroken, event.LayerApp.String()
			v.RuledOut = appRuled
			if !beyondWorks {
				v.Status, v.BrokenLayer, v.Confidence = StatusUnknown, BrokenUnknown, Medium
				v.Verdict = fmt.Sprintf("The app targets %s did not answer, but no internet or DNS probes were run to show the layers below are healthy, so the broken layer cannot be placed. This is most likely that remote service, not the local network.", strings.Join(app.targets, ", "))
				v.NextStep = "Run again with internet and DNS probes enabled."
				return v.done(o, events)
			}
			v.Confidence = High
			if internet.ok == 0 {
				v.Confidence = Medium
			}
			class := ""
			if len(app.classes) > 0 {
				class = " (" + strings.Join(app.classes, ", ") + ")"
			}
			v.Verdict = fmt.Sprintf("The layers below worked, but the app service %s did not answer%s. That remote service is most likely down or blocking this machine, not the local network.", strings.Join(app.targets, ", "), class)
			v.NextStep = "No action needed on this machine; check the service's status page or test it from another network."
			return v.done(o, events)
		case app.ok < app.total:
			v.Status, v.BrokenLayer, v.Confidence = StatusDegraded, BrokenNone, Medium
			v.RuledOut = appRuled
			v.Verdict = fmt.Sprintf("The network is up, but only %d of %d app targets answered: %s did not answer (%s). This is degraded, not an outage; that remote service is most likely down or blocking this machine.",
				app.ok, app.total, strings.Join(app.failedTargets, ", "), strings.Join(app.classes, ", "))
			v.NextStep = "No action needed unless that service matters; test the failed target from another network to compare."
			return v.done(o, events)
		}
	}

	// --- Healthy ------------------------------------------------------
	v.Status, v.BrokenLayer, v.Confidence = StatusHealthy, BrokenNone, High
	v.RuledOut = append([]string{}, ruled...)
	if internet.ok > 0 && !contains(v.RuledOut, "internet") {
		v.RuledOut = append(v.RuledOut, "internet")
	}
	if (cfg.ok > 0 || pub.ok > 0) && !contains(v.RuledOut, "dns") {
		v.RuledOut = append(v.RuledOut, "dns")
	}
	if app.total > 0 && app.ok == app.total {
		v.RuledOut = append(v.RuledOut, "app")
	}
	switch {
	case gwKnown && gwICMP.failed():
		v.Verdict = "Everything checked looks healthy. The router does not answer pings, but traffic beyond it works, so that is not a problem."
		v.NextStep = "Nothing to do; run again if something feels wrong."
	case internet.total == 0 && cfg.total == 0 && pub.total == 0:
		v.Status = StatusUnknown
		v.Confidence = Medium
		v.Verdict = fmt.Sprintf("Link and address look healthy on %s, but no internet or DNS probes were run, so the path beyond the router is unverified.", o.iface)
		v.NextStep = "Run again with internet and DNS probes enabled."
	default:
		v.Verdict = "Everything checked looks healthy: every layer that was tested answered."
		v.NextStep = "Nothing to do; run again if something feels wrong."
	}
	return v.done(o, events)
}
