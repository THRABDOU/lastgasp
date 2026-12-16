package diagnose

import (
	"fmt"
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

	addrKnown bool
	usable    []string
	linkLocal []string

	gwKnown    bool
	gwIP       string
	gwMAC      string
	gwNeigh    string
	gwResolved bool

	probes []probeObs
}

type probeObs struct {
	at        time.Time
	layer     event.Layer
	role      string
	proto     string
	target    string
	ok        bool
	class     string
	latencyMs float64
	errText   string
}

func observe(events []event.Event) obs {
	var o obs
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
		case event.KindAddressState:
			o.addrKnown = true
			o.usable = strSlice(e, "usable")
			o.linkLocal = strSlice(e, "link_local")
		case event.KindGatewayState:
			o.gwKnown = true
			o.gwIP = e.Str("ip")
			o.gwMAC = e.Str("mac")
			o.gwNeigh = e.Str("neigh")
			o.gwResolved = e.Bool("resolved")
		case event.KindProbeOK, event.KindProbeFail:
			o.probes = append(o.probes, probeObs{
				at:        e.At,
				layer:     e.Layer,
				role:      e.Str("role"),
				proto:     e.Str("proto"),
				target:    e.Str("target"),
				ok:        e.Kind == event.KindProbeOK,
				class:     e.Str("class"),
				latencyMs: e.Float("latency_ms"),
				errText:   e.Str("error"),
			})
		}
	}
	return o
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
// The order is fixed: link, address, gateway, internet, DNS. A layer is only
// called broken when the evidence supports it; when the evidence is missing
// the verdict is "unknown" rather than a guess.
func Evaluate(events []event.Event) Verdict {
	o := observe(events)
	v := Verdict{}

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
	ruled := []string{"link"}

	// --- Address ------------------------------------------------------
	if !o.addrKnown {
		v.Status, v.BrokenLayer, v.Confidence = StatusUnknown, BrokenUnknown, Low
		v.Verdict = "The link is up, but the address state could not be determined."
		v.RuledOut = ruled
		v.NextStep = "Run doctor on Linux to read interface addresses."
		return v.done(o, events)
	}
	if len(o.usable) == 0 {
		v.Status, v.BrokenLayer, v.Confidence = StatusBroken, event.LayerAddress.String(), High
		if len(o.linkLocal) > 0 {
			v.Verdict = fmt.Sprintf("DHCP failed: the machine has only a self-assigned address (%s).", strings.Join(o.linkLocal, ", "))
			v.NextStep = "Check that DHCP is enabled on the router, or set a static address."
		} else {
			v.Verdict = fmt.Sprintf("Interface %s has no usable IP address.", o.iface)
			v.NextStep = "Renew the DHCP lease, or check the router's DHCP service."
		}
		v.RuledOut = ruled
		return v.done(o, events)
	}
	ruled = append(ruled, "address")

	internet := summarize(o.probesFor(event.LayerInternet, ""))
	gwICMP := summarize(o.probesFor(event.LayerGateway, ""))
	cfg := summarize(o.probesFor(event.LayerDNS, event.RoleDNSConfigured))
	pub := summarize(o.probesFor(event.LayerDNS, event.RoleDNSPublic))
	gwKnown := o.gwKnown && o.gwIP != ""
	gwVerified := false

	// Something answered beyond the router. Used to tell "the router is dead"
	// apart from "the router only ignores pings".
	beyondWorks := internet.ok > 0 || cfg.ok > 0 || pub.ok > 0
	testedBeyond := internet.total > 0 || cfg.total > 0 || pub.total > 0

	// --- Gateway ------------------------------------------------------
	if gwKnown {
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
			v.Verdict = fmt.Sprintf("Your configured DNS resolver (%s) is not answering. No public resolver was tested to compare against.", cfgTargets)
			v.NextStep = "Check the DNS server address on the router or on this machine."
		}
		v.RuledOut = dnsRuled
		return v.done(o, events)
	}

	// --- Degraded, but not broken --------------------------------------
	if internet.total > 1 && internet.ok > 0 && internet.ok < internet.total {
		v.Status, v.BrokenLayer, v.Confidence = StatusDegraded, BrokenNone, Medium
		v.RuledOut = append([]string{}, ruled...)
		v.Verdict = fmt.Sprintf("The network is up, but only %d of %d internet targets answered: %s did not answer (%s). This is degraded, not an outage; the remote target or a firewall may be blocking it.",
			internet.ok, internet.total, strings.Join(internet.failedTargets, ", "), strings.Join(internet.classes, ", "))
		v.NextStep = "No action needed unless real traffic fails; test the failed target from another network to compare."
		return v.done(o, events)
	}

	// --- Healthy ------------------------------------------------------
	v.Status, v.BrokenLayer, v.Confidence = StatusHealthy, BrokenNone, High
	v.RuledOut = append([]string{}, ruled...)
	if internet.ok > 0 {
		v.RuledOut = append(v.RuledOut, "internet")
	}
	if cfg.ok > 0 || pub.ok > 0 {
		v.RuledOut = append(v.RuledOut, "dns")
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
