package diagnose

import (
	"fmt"
	"strings"

	"github.com/lanpus/lastgasp/internal/event"
)

// Ladder statuses.
const (
	RowOK       = "ok"
	RowDegraded = "degraded"
	RowBroken   = "broken"
	RowSkipped  = "skipped"
	RowUnknown  = "unknown"
)

// Row is one rung of the doctor ladder.
type Row struct {
	Layer   string `json:"layer"`
	Status  string `json:"status"`
	Summary string `json:"summary"`
}

// Ladder renders the per-layer state from the same events Evaluate reads, so
// the picture and the verdict can never disagree.
func Ladder(events []event.Event) []Row {
	o := observe(events)
	rows := []Row{
		linkRow(o),
		addressRow(o),
		gatewayRow(o),
		internetRow(o),
		dnsRow(o),
		appRow(o),
	}
	return rows
}

func linkRow(o obs) Row {
	row := Row{Layer: event.LayerLink.String()}
	if !o.linkKnown {
		row.Status, row.Summary = RowUnknown, "link state not determined"
		return row
	}
	switch {
	case o.iface == "":
		row.Status, row.Summary = RowBroken, "no usable network interface"
	case !o.linkUp:
		row.Status, row.Summary = RowBroken, fmt.Sprintf("%s administratively down", o.iface)
	case !o.carrier:
		row.Status, row.Summary = RowBroken, fmt.Sprintf("%s up, no carrier", o.iface)
	case o.wifiKnown && !o.wifiAssociated:
		row.Status, row.Summary = RowBroken, fmt.Sprintf("%s Wi-Fi disassociated (no SSID)", o.iface)
	default:
		row.Status, row.Summary = RowOK, fmt.Sprintf("%s up, carrier present", o.iface)
	}
	return row
}

func addressRow(o obs) Row {
	row := Row{Layer: event.LayerAddress.String()}
	if !o.addrKnown {
		row.Status, row.Summary = RowUnknown, "address state not determined"
		return row
	}
	switch {
	case o.dhcpNAK:
		row.Status, row.Summary = RowBroken, "DHCP NAK (lease refused)"
	case len(o.usable) > 0 && o.addrChanged:
		row.Status, row.Summary = RowBroken, "address changed just before failure (lease problem)"
	case len(o.usable) > 0:
		row.Status, row.Summary = RowOK, strings.Join(o.usable, ", ")
	case len(o.linkLocal) > 0:
		row.Status, row.Summary = RowBroken, fmt.Sprintf("self-assigned %s (DHCP failed)", strings.Join(o.linkLocal, ", "))
	case o.dhcpLeaseLost():
		row.Status, row.Summary = RowBroken, fmt.Sprintf("no lease (DHCP %s)", o.dhcpLastState)
	default:
		row.Status, row.Summary = RowBroken, "no usable address"
	}
	return row
}

func gatewayRow(o obs) Row {
	row := Row{Layer: event.LayerGateway.String()}
	if !o.gwKnown || o.gwIP == "" {
		row.Status, row.Summary = RowUnknown, "no default gateway found"
		return row
	}
	if o.gwMACChanged {
		row.Status, row.Summary = RowBroken, fmt.Sprintf("%s: MAC changed from %s to %s", o.gwIP, o.gwOldMAC, o.gwNewMAC)
		return row
	}
	if !o.gwResolved {
		row.Status = RowBroken
		row.Summary = fmt.Sprintf("%s: ARP unresolved (%s)", o.gwIP, neighLabel(o.gwNeigh))
		return row
	}
	icmp := summarize(o.probesFor(event.LayerGateway, ""))
	inet := summarize(o.probesFor(event.LayerInternet, ""))
	cfg := summarize(o.probesFor(event.LayerDNS, event.RoleDNSConfigured))
	pub := summarize(o.probesFor(event.LayerDNS, event.RoleDNSPublic))
	mac := ""
	if o.gwMAC != "" {
		mac = " (" + o.gwMAC + ")"
	}
	switch {
	case icmp.ok > 0:
		row.Status, row.Summary = RowOK, fmt.Sprintf("%s%s, %.1f ms", o.gwIP, mac, icmp.avgMs)
	case icmp.failed() && !inet.failed() && inet.ok == 0 && cfg.ok == 0 && pub.ok == 0:
		row.Status, row.Summary = RowDegraded, fmt.Sprintf("%s%s ignores ping; ARP resolves, nothing beyond tested", o.gwIP, mac)
	case icmp.failed() && inet.ok == 0 && cfg.ok == 0 && pub.ok == 0:
		row.Status, row.Summary = RowBroken, fmt.Sprintf("%s%s does not answer ping; nothing beyond it is reachable", o.gwIP, mac)
	case icmp.failed():
		// Ping is filtered, but ARP resolves and traffic beyond the router
		// works: a common router setting, not a fault.
		row.Status, row.Summary = RowOK, fmt.Sprintf("%s%s ignores ping; ARP resolves, traffic beyond works", o.gwIP, mac)
	default:
		row.Status, row.Summary = RowOK, fmt.Sprintf("%s%s, ARP resolves (ping not tested)", o.gwIP, mac)
	}
	return row
}

func neighLabel(s string) string {
	if s == "" {
		return "unknown"
	}
	return s
}

func internetRow(o obs) Row {
	row := Row{Layer: event.LayerInternet.String()}
	ps := o.probesFor(event.LayerInternet, "")
	s := summarize(ps)
	if works, broken, okT, badT, badClass, split := splitStack(ps); split {
		row.Status = RowBroken
		detail := ""
		if badClass != "" {
			detail = " (" + badClass + ")"
		}
		row.Summary = fmt.Sprintf("%s works (%s), %s fails (%s%s)", works, okT, broken, badT, detail)
		return row
	}
	switch {
	case s.total == 0:
		row.Status, row.Summary = RowUnknown, "not tested"
	case s.ok == 0:
		row.Status = RowBroken
		row.Summary = fmt.Sprintf("0/%d reachable (%s)", s.total, strings.Join(s.classes, ", "))
	case s.ok < s.total:
		row.Status = RowDegraded
		row.Summary = fmt.Sprintf("%d/%d reachable, avg %.1f ms (%s failed)", s.ok, s.total, s.avgMs, strings.Join(s.failedTargets, ", "))
	default:
		row.Status = RowOK
		row.Summary = fmt.Sprintf("%d/%d reachable, avg %.1f ms", s.total, s.total, s.avgMs)
	}
	return row
}

func dnsRow(o obs) Row {
	row := Row{Layer: event.LayerDNS.String()}
	cfg := summarize(o.probesFor(event.LayerDNS, event.RoleDNSConfigured))
	pub := summarize(o.probesFor(event.LayerDNS, event.RoleDNSPublic))
	if cfg.total == 0 && pub.total == 0 {
		row.Status, row.Summary = RowUnknown, "not tested"
		return row
	}

	parts := []string{dnsPart("configured", cfg), dnsPart("public", pub)}
	row.Summary = strings.Join(parts, " · ")

	switch {
	case cfg.total > 0 && cfg.failed():
		row.Status = RowBroken
	case pub.total > 0 && pub.failed() && cfg.ok > 0:
		// Configured resolver works; a blocked public resolver is common and
		// does not affect the user, so the row stays OK with a note.
		row.Status = RowOK
		row.Summary = strings.Join(parts, " · ") + " (public blocked; not a problem)"
	case cfg.ok > 0 || pub.ok > 0:
		row.Status = RowOK
	default:
		row.Status = RowUnknown
	}
	return row
}

func appRow(o obs) Row {
	row := Row{Layer: event.LayerApp.String()}
	s := summarize(o.probesFor(event.LayerApp, ""))
	switch {
	case s.total == 0:
		row.Status, row.Summary = RowSkipped, "not checked (no app targets configured)"
	case s.ok == 0:
		row.Status = RowBroken
		row.Summary = fmt.Sprintf("0/%d reachable (%s)", s.total, strings.Join(s.classes, ", "))
	case s.ok < s.total:
		row.Status = RowDegraded
		row.Summary = fmt.Sprintf("%d/%d reachable (%s failed)", s.ok, s.total, strings.Join(s.failedTargets, ", "))
	default:
		row.Status = RowOK
		row.Summary = fmt.Sprintf("%d/%d reachable, avg %.1f ms", s.total, s.total, s.avgMs)
	}
	return row
}

func dnsPart(label string, s probeSummary) string {
	switch {
	case s.total == 0:
		return label + " not tested"
	case s.ok > 0 && s.ok == s.total:
		return fmt.Sprintf("%s %s %.1f ms", label, strings.Join(s.targets, ", "), s.avgMs)
	case s.ok > 0:
		return fmt.Sprintf("%s %s %.1f ms (%d/%d answered)", label, strings.Join(s.targets, ", "), s.avgMs, s.ok, s.total)
	default:
		return fmt.Sprintf("%s %s failed (%s)", label, strings.Join(s.targets, ", "), strings.Join(s.classes, ", "))
	}
}
