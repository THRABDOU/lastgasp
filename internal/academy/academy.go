// Package academy is LastGasp's lab mode: a small set of realistic network
// failures, each with a story, an event timeline, a multiple-choice question
// and the verdict the real diagnosis rules produce for that timeline.
//
// Nothing here opens a socket or needs privileges. The student reads the
// evidence, picks the layer they think is broken, and then sees the same
// verdict a live incident would have produced — computed by diagnose.Evaluate
// on the scenario's events, never hard-coded.
package academy

import (
	"time"

	"github.com/lanpus/lastgasp/internal/diagnose"
	"github.com/lanpus/lastgasp/internal/event"
)

// Schema tags every JSON document the lab mode prints.
const Schema = "lastgasp.lab.v1"

// Choice is one answer the student can pick. Exactly one choice per scenario
// has Correct set.
type Choice struct {
	Text    string `json:"text"`
	Correct bool   `json:"-"`
}

// Scenario is one lab exercise.
type Scenario struct {
	ID          string        `json:"id"`
	Title       string        `json:"title"`
	Layer       string        `json:"layer"` // the broken layer the evidence points at
	Story       string        `json:"story"`
	Events      []event.Event `json:"events"`
	Question    string        `json:"question"`
	Choices     []Choice      `json:"choices"`
	Answer      int           `json:"answer"` // index into Choices of the correct answer
	Explanation string        `json:"explanation"`
	NextStep    string        `json:"next_step"`
}

// base is the fixed UTC morning every scenario happens on. All timestamps are
// pinned so the lab output, tests and JSON are byte-stable.
func base(sec int) time.Time {
	return time.Date(2026, 12, 1, 3, 12, 0, 0, time.UTC).Add(time.Duration(sec) * time.Second)
}

const (
	iface   = "eth0"
	gateway = "192.168.1.1"
)

// The building blocks are plain constructors rather than literals so every
// scenario speaks the exact same event vocabulary as the daemon.
func linkState(sec int, up, carrier bool) event.Event {
	return event.New(base(sec), iface, event.LayerLink, event.KindLinkState, map[string]any{"up": up, "carrier": carrier})
}

func addressState(sec int, usable []string, linkLocal []string) event.Event {
	if usable == nil {
		usable = []string{}
	}
	if linkLocal == nil {
		linkLocal = []string{}
	}
	return event.New(base(sec), iface, event.LayerAddress, event.KindAddressState, map[string]any{"usable": usable, "link_local": linkLocal})
}

func gatewayState(sec int, resolved bool) event.Event {
	return event.New(base(sec), iface, event.LayerGateway, event.KindGatewayState, map[string]any{
		"ip": gateway, "mac": "aa:bb:cc:dd:ee:ff", "neigh": "reachable", "resolved": resolved,
	})
}

func probeOK(sec int, layer event.Layer, role, proto, target string, ms float64) event.Event {
	return event.New(base(sec), iface, layer, event.KindProbeOK, map[string]any{
		"role": role, "proto": proto, "target": target, "ok": true, "latency_ms": ms,
	})
}

func probeFail(sec int, layer event.Layer, role, proto, target, class, errText string) event.Event {
	d := map[string]any{"role": role, "proto": proto, "target": target, "ok": false, "class": class}
	if errText != "" {
		d["error"] = errText
	}
	return event.New(base(sec), iface, layer, event.KindProbeFail, d)
}

// healthyBelow returns the common link/address/gateway-OK prologue.
func healthyBelow() []event.Event {
	return []event.Event{
		linkState(7, true, true),
		addressState(7, []string{"192.168.1.42/24"}, nil),
		gatewayState(7, true),
		probeOK(8, event.LayerGateway, event.RoleGateway, "icmp", gateway, 1.2),
	}
}

// choiceList builds the choices and finds the correct index.
func choiceList(correct string, others ...string) ([]Choice, int) {
	all := append([]string{correct}, others...)
	out := make([]Choice, 0, len(all))
	for _, c := range all {
		out = append(out, Choice{Text: c})
	}
	return out, 0
}

// All returns every scenario in stable teaching order (lowest layer first).
// The result is a deep copy: a caller cannot change the package's scenarios.
func All() []Scenario {
	scenarios := []Scenario{
		rogueDHCP(),
		flappingLink(),
		upstreamBlackhole(),
		deadResolver(),
		dnsHijack(),
	}
	out := make([]Scenario, len(scenarios))
	for i, s := range scenarios {
		out[i] = s.clone()
	}
	return out
}

// ByID returns one scenario by its id.
func ByID(id string) (Scenario, bool) {
	for _, s := range All() {
		if s.ID == id {
			return s, true
		}
	}
	return Scenario{}, false
}

// Check reports whether answer is the correct choice index.
func (s Scenario) Check(answer int) bool { return answer == s.Answer }

// Verdict runs the real diagnosis rules on the scenario's events.
func (s Scenario) Verdict() diagnose.Verdict {
	return diagnose.Evaluate(s.Events)
}

// clone deep-copies the scenario so callers can never mutate the originals.
func (s Scenario) clone() Scenario {
	out := s
	out.Choices = append([]Choice(nil), s.Choices...)
	out.Events = make([]event.Event, len(s.Events))
	for i, e := range s.Events {
		ne := e
		if e.Data != nil {
			ne.Data = make(map[string]any, len(e.Data))
			for k, v := range e.Data {
				ne.Data[k] = cloneValue(v)
			}
		}
		out.Events[i] = ne
	}
	return out
}

func cloneValue(v any) any {
	switch t := v.(type) {
	case []string:
		return append([]string(nil), t...)
	case []any:
		out := make([]any, len(t))
		for i, x := range t {
			out[i] = cloneValue(x)
		}
		return out
	default:
		return v
	}
}

// --- the five scenarios --------------------------------------------------------

func rogueDHCP() Scenario {
	choices, answer := choiceList(
		"The IP address layer: DHCP refused the lease (lease problem or rogue DHCP server)",
		"The physical link: the cable or Wi-Fi is down",
		"The gateway router: it is not reachable on the local network",
		"The internet path beyond the router: the ISP is down",
	)
	return Scenario{
		ID:    "rogue-dhcp",
		Title: "Rogue DHCP server refuses the lease",
		Layer: "address",
		Story: "The laptop is plugged into the office network. The link light is on and the interface is up, " +
			"but DHCP requests are answered by a NAK: the machine has no usable address. " +
			"Nothing beyond the local network can be reached from this machine.",
		Events: []event.Event{
			linkState(7, true, true),
			addressState(7, nil, nil),
			event.New(base(7), iface, event.LayerAddress, event.KindDHCPNAK, map[string]any{
				"server": "192.168.1.1", "address": "192.168.1.50",
			}),
			probeFail(8, event.LayerGateway, event.RoleGateway, "icmp", gateway, "unreachable", "network is unreachable"),
			probeFail(8, event.LayerInternet, event.RoleInternet, "tcp", "1.1.1.1:443", "unreachable", "network is unreachable"),
		},
		Question: "The link is up but the machine has no usable address. Which layer is most likely broken?",
		Choices:  choices,
		Answer:   answer,
		Explanation: "The link came up and reported carrier, so the cable and port are fine. The failure happened at the " +
			"address layer: the DHCP server sent a NAK refusing the lease request. With no usable address, the gateway " +
			"and everything above it are unreachable too, but they are not the cause. A NAK usually means a stale " +
			"reservation, a rogue DHCP server on the LAN, or an exhausted address pool.",
		NextStep: "Release and renew the lease, check the DHCP server's scope and reservations, and look for a second DHCP server on the LAN.",
	}
}

func flappingLink() Scenario {
	choices, answer := choiceList(
		"The physical link layer: the carrier keeps dropping (flapping cable or port)",
		"The IP address layer: the DHCP lease has expired",
		"The gateway router: ARP resolution for 192.168.1.1 fails",
		"DNS: the configured resolver is not answering",
	)
	return Scenario{
		ID:    "flapping-link",
		Title: "Flapping link: the carrier keeps dropping",
		Layer: "link",
		Story: "The connection has been coming and going all morning. Probes work for a few seconds, then " +
			"the interface loses carrier, then it comes back, then it drops again. The last thing the recorder saw " +
			"was the link down with no carrier.",
		Events: []event.Event{
			linkState(0, true, true),
			addressState(0, []string{"192.168.1.42/24"}, nil),
			gatewayState(0, true),
			probeOK(1, event.LayerGateway, event.RoleGateway, "icmp", gateway, 1.3),
			probeOK(1, event.LayerInternet, event.RoleInternet, "tcp", "1.1.1.1:443", 12.1),
			probeOK(1, event.LayerDNS, event.RoleDNSConfigured, "dns-udp", "192.168.1.1:53", 9.4),
			// First flap: carrier lost while the interface stays administratively up.
			linkState(2, true, false),
			probeFail(3, event.LayerGateway, event.RoleGateway, "icmp", gateway, "timeout", "i/o timeout"),
			// It comes back...
			linkState(6, true, true),
			probeOK(7, event.LayerGateway, event.RoleGateway, "icmp", gateway, 1.4),
			probeOK(7, event.LayerInternet, event.RoleInternet, "tcp", "1.1.1.1:443", 11.8),
			// ...and drops again. The latest state is what the verdict reflects.
			linkState(12, true, false),
			probeFail(13, event.LayerGateway, event.RoleGateway, "icmp", gateway, "timeout", "i/o timeout"),
			probeFail(13, event.LayerInternet, event.RoleInternet, "tcp", "1.1.1.1:443", "timeout", "i/o timeout"),
		},
		Question: "Traffic works briefly, then fails, then recovers, then fails again. Where is the fault?",
		Choices:  choices,
		Answer:   answer,
		Explanation: "The lowest rung is the first one that breaks. The interface stays administratively up, but it " +
			"loses carrier while probes to the gateway, internet and DNS time out, and everything recovers the moment " +
			"carrier returns. That pattern is a physical link problem: a loose or damaged cable, a failing port, or a " +
			"flaky Wi-Fi association. Nothing above the link needs explaining while the link itself keeps dropping.",
		NextStep: "Swap the cable and try another switch port (or reconnect to Wi-Fi), then watch whether link.state keeps flapping.",
	}
}

func upstreamBlackhole() Scenario {
	choices, answer := choiceList(
		"The internet path beyond the router: the problem is upstream (ISP or modem WAN side)",
		"The physical link layer: the cable has no carrier",
		"The gateway router: it is not reachable on the local network",
		"DNS: only the configured resolver is failing",
	)
	return Scenario{
		ID:    "upstream-blackhole",
		Title: "Upstream blackhole: the router is fine, everything beyond it is not",
		Layer: "internet",
		Story: "The internet light on the modem is off. The machine still has its address and can ping the router " +
			"at 192.168.1.1 in about a millisecond, but every external target and both DNS resolvers time out.",
		Events: []event.Event{
			linkState(7, true, true),
			addressState(7, []string{"192.168.1.42/24"}, nil),
			gatewayState(7, true),
			probeOK(8, event.LayerGateway, event.RoleGateway, "icmp", gateway, 1.2),
			probeFail(8, event.LayerInternet, event.RoleInternet, "tcp", "1.1.1.1:443", "timeout", "i/o timeout"),
			probeFail(8, event.LayerInternet, event.RoleInternet, "tcp", "8.8.8.8:443", "timeout", "i/o timeout"),
			probeFail(9, event.LayerDNS, event.RoleDNSConfigured, "dns-udp", "192.168.1.1:53", "timeout", "i/o timeout"),
			probeFail(9, event.LayerDNS, event.RoleDNSPublic, "dns-udp", "1.1.1.1:53", "timeout", "i/o timeout"),
		},
		Question: "Ping to the router works and ARP resolves, but every target beyond it fails. Which layer is broken?",
		Choices:  choices,
		Answer:   answer,
		Explanation: "Link, address and gateway all answered: carrier is present, the machine holds a usable address, " +
			"the gateway resolved in ARP, and ICMP to 192.168.1.1 succeeded. The first rung that fails is the internet " +
			"layer, where every TCP target timed out; DNS failed too, but only because it also has to cross the same " +
			"broken upstream path. With everything beyond the router unreachable, the most likely cause is upstream of " +
			"the router: the modem's WAN side or the ISP.",
		NextStep: "Check the router's WAN light and logs around 03:12 UTC, and power-cycle the modem or contact the ISP.",
	}
}

func deadResolver() Scenario {
	choices, answer := choiceList(
		"DNS: the configured resolver is failing, while public DNS works",
		"The physical link layer: the cable has no carrier",
		"The gateway router: it is not reachable on the local network",
		"The internet path beyond the router: the ISP is down",
	)
	return Scenario{
		ID:    "dead-resolver",
		Title: "Dead resolver: the configured DNS server does not answer",
		Layer: "dns",
		Story: "Web pages fail to load by name, but pinging 1.1.1.1 by IP works. The resolver handed out by DHCP " +
			"(192.168.1.1) times out, while querying a public resolver (1.1.1.1) succeeds.",
		Events: []event.Event{
			linkState(7, true, true),
			addressState(7, []string{"192.168.1.42/24"}, nil),
			gatewayState(7, true),
			probeOK(8, event.LayerGateway, event.RoleGateway, "icmp", gateway, 1.2),
			probeOK(8, event.LayerInternet, event.RoleInternet, "tcp", "1.1.1.1:443", 12.4),
			probeOK(8, event.LayerInternet, event.RoleInternet, "tcp", "8.8.8.8:443", 14.1),
			probeFail(9, event.LayerDNS, event.RoleDNSConfigured, "dns-udp", "192.168.1.1:53", "timeout", "i/o timeout"),
			probeOK(9, event.LayerDNS, event.RoleDNSPublic, "dns-udp", "1.1.1.1:53", 12.0),
		},
		Question: "Names do not resolve, IP addresses still work, and a public resolver answers. Which layer is broken?",
		Choices:  choices,
		Answer:   answer,
		Explanation: "The lab is exact here: link, address, gateway and internet all answered, so none of them is the " +
			"broken layer. Two DNS probes went out. The configured resolver 192.168.1.1:53 timed out, while the public " +
			"resolver 1.1.1.1:53 returned an answer over the same internet path. That isolates the failure to the " +
			"configured DNS resolver, not to connectivity.",
		NextStep: "Point the machine or the router at a public resolver (1.1.1.1 or 8.8.8.8), or fix the local DNS forwarder, then check again.",
	}
}

func dnsHijack() Scenario {
	choices, answer := choiceList(
		"DNS: the configured resolver is giving bad answers (hijacked or forged responses)",
		"The physical link layer: the cable has no carrier",
		"The gateway router: ARP resolution fails",
		"The internet path beyond the router: the ISP is down",
	)
	return Scenario{
		ID:    "dns-hijack",
		Title: "DNS hijack: forged answers from the configured resolver",
		Layer: "dns",
		Story: "The coffee-shop Wi-Fi works for IP traffic, but some names fail to resolve. The configured resolver " +
			"192.168.1.1 answers instantly with SERVFAIL or NXDOMAIN for names that exist, while the same query to " +
			"the public resolver 1.1.1.1 returns the right answer over the same internet connection.",
		Events: []event.Event{
			linkState(7, true, true),
			addressState(7, []string{"192.168.1.42/24"}, nil),
			gatewayState(7, true),
			probeOK(8, event.LayerGateway, event.RoleGateway, "icmp", gateway, 1.2),
			probeOK(8, event.LayerInternet, event.RoleInternet, "tcp", "1.1.1.1:443", 13.2),
			probeOK(8, event.LayerInternet, event.RoleInternet, "tcp", "8.8.8.8:443", 15.0),
			probeFail(9, event.LayerDNS, event.RoleDNSConfigured, "dns-udp", "192.168.1.1:53", "servfail", "SERVFAIL"),
			probeFail(10, event.LayerDNS, event.RoleDNSConfigured, "dns-tcp", "192.168.1.1:53", "nxdomain", "NXDOMAIN for a name that exists"),
			probeOK(11, event.LayerDNS, event.RoleDNSPublic, "dns-udp", "1.1.1.1:53", 12.6),
		},
		Question: "The configured resolver answers with forged errors while public DNS succeeds. Which layer is broken?",
		Choices:  choices,
		Answer:   answer,
		Explanation: "Connectivity is not the problem: the link has carrier, the machine has a usable address, the " +
			"gateway resolved in ARP and answered ping, and TCP to both internet targets succeeded. The failure shows " +
			"up only in DNS: every query to the configured resolver 192.168.1.1:53 failed (SERVFAIL, then NXDOMAIN " +
			"for a name that exists), while the public resolver 1.1.1.1:53 answered over the same path. A resolver that " +
			"answers quickly with wrong results is worse than one that is silent: that is a hijacked or misbehaving " +
			"DNS resolver.",
		NextStep: "Stop trusting the resolver handed out on this network: use a public resolver you trust over an encrypted or verified channel, and report the hijacking to the network operator.",
	}
}
