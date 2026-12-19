package bundle

import (
	"bytes"
	"encoding/json"
	"fmt"
	"html/template"
	"strings"
	"time"

	"github.com/lanpus/lastgasp/internal/capture"
	"github.com/lanpus/lastgasp/internal/diagnose"
	"github.com/lanpus/lastgasp/internal/event"
	"github.com/lanpus/lastgasp/internal/store"
)

// reportData is what the HTML template sees.
type reportData struct {
	Title       string
	Incident    store.Incident
	Verdict     diagnose.Verdict
	HasVerdict  bool
	Events      []reportEvent
	Packets     []reportPacket
	HasCapture  bool
	Redacted    bool
	CreatedAt   time.Time
	Host        HostInfo
	Notes       []string
	Tool        string
	CaptureNote string
}

type reportEvent struct {
	At     time.Time
	Layer  string
	Kind   string
	Detail string
	Ref    string
}

type reportPacket struct {
	At      time.Time
	Summary string
	Length  int
	Kept    int
	Note    string
}

// ReportHTML renders the incident as one self-contained HTML file: no
// network, no scripts from elsewhere, no fonts to download. It opens from a
// USB stick on a machine with no internet and still tells the story.
func ReportHTML(b *Bundle, opts Options) ([]byte, error) {
	if b == nil {
		return nil, fmt.Errorf("bundle: nothing to report")
	}
	data := reportData{
		Title:      "LastGasp incident " + b.Incident.ID,
		Incident:   b.Incident,
		CreatedAt:  opts.CreatedAt,
		Host:       opts.Host,
		Notes:      opts.Notes,
		Tool:       opts.Tool,
		Redacted:   opts.Redacted,
		HasCapture: len(b.Packets) > 0,
	}
	if data.CreatedAt.IsZero() {
		data.CreatedAt = time.Now().UTC()
	}
	var v diagnose.Verdict
	if err := json.Unmarshal(b.Incident.Verdict, &v); err == nil && v.Status != "" {
		data.Verdict = v
		data.HasVerdict = true
	}
	for _, ev := range b.Events {
		data.Events = append(data.Events, reportEvent{
			At:     ev.At,
			Layer:  ev.Layer.String(),
			Kind:   ev.Kind,
			Detail: eventDetail(ev),
			Ref:    ev.Str("ref"),
		})
	}
	for _, p := range b.Packets {
		sum := capture.Summarize(p)
		data.Packets = append(data.Packets, reportPacket{
			At:      p.At,
			Summary: packetSummary(sum),
			Length:  sum.Length,
			Kept:    sum.Kept,
			Note:    sum.Note,
		})
	}
	if note := opts.Notes; len(note) > 0 {
		data.CaptureNote = strings.Join(note, "; ")
	}

	var buf bytes.Buffer
	if err := reportTemplate.Execute(&buf, data); err != nil {
		return nil, fmt.Errorf("bundle: render report: %w", err)
	}
	return buf.Bytes(), nil
}

// eventDetail describes one event in a sentence.
func eventDetail(ev event.Event) string {
	switch ev.Kind {
	case event.KindProbeOK, event.KindProbeFail:
		status := "ok"
		if ev.Kind == event.KindProbeFail {
			status = "failed"
		}
		latency := ""
		if _, ok := ev.Data["latency_ms"]; ok {
			latency = fmt.Sprintf(" %.0f ms", ev.Float("latency_ms"))
		}
		return fmt.Sprintf("%s probe %s %s%s", ev.Str("role"), status, ev.Str("target"), latency)
	case event.KindLinkState:
		return fmt.Sprintf("link up=%v carrier=%v", ev.Bool("up"), ev.Bool("carrier"))
	case event.KindAddressState:
		return fmt.Sprintf("usable addresses: %v", ev.Data["usable"])
	case event.KindGatewayState:
		return fmt.Sprintf("gateway %s via %s", ev.Str("ip"), ev.Str("mac"))
	case event.KindSuspend:
		return "the machine suspended"
	case event.KindResume:
		return "the machine resumed"
	case event.KindClockStep:
		return "the clock stepped"
	case event.KindCoverageGap:
		return "coverage gap: " + ev.Str("reason")
	case event.KindLinkUp:
		return "the link came up"
	case event.KindLinkDown:
		return "the link went down"
	case event.KindRouteAdded:
		return "route added: " + ev.Str("destination")
	case event.KindRouteGone:
		return "route removed: " + ev.Str("destination")
	case event.KindWifiChange:
		return "wi-fi changed"
	case event.KindAddressChange:
		return "address changed"
	case event.KindNeighChange:
		return "neighbour changed"
	default:
		if len(ev.Data) == 0 {
			return ev.Kind
		}
		b, err := json.Marshal(ev.Data)
		if err != nil {
			return ev.Kind
		}
		return string(b)
	}
}

// packetSummary describes one packet in a line.
func packetSummary(s capture.PacketSummary) string {
	f := s.Frame
	switch {
	case f.ARP:
		return "ARP"
	case f.IsUDP() && f.HasUDPPort(capture.PortDNS):
		return "DNS " + strings.Join(f.DNSNames, " ")
	case f.IsUDP() && (f.HasUDPPort(capture.PortDHCP) || f.HasUDPPort(capture.PortDHCPClient)):
		return "DHCP"
	case f.Protocol == capture.ProtoICMP:
		return "ICMP"
	case f.Protocol == capture.ProtoICMPv6:
		return "ICMPv6"
	case f.IsTCP():
		return fmt.Sprintf("TCP %d -> %d flags 0x%02x", f.SrcPort, f.DstPort, f.TCPFlags)
	default:
		return "frame"
	}
}

var reportTemplate = template.Must(template.New("report").Funcs(template.FuncMap{
	"rfc": func(t time.Time) string { return t.UTC().Format("2006-01-02 15:04:05.000Z") },
	"list": func(items []string) string {
		if len(items) == 0 {
			return ""
		}
		return strings.Join(items, ", ")
	},
}).Parse(`<!doctype html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>{{ .Title }}</title>
<style>
  :root {
    --bg: #06030c; --panel: #10091d; --line: #362044; --text: #f1e9ff;
    --muted: #bca9ce; --ok: #4cde9a; --warn: #e8bd65; --bad: #ff426c; --unknown: #91849f;
    --accent: #d580ff;
  }
  @media print, (prefers-color-scheme: light) {
    :root {
      --bg: #f6f8fa; --panel: #ffffff; --line: #d0d7de; --text: #1f2328;
      --muted: #57606a; --accent: #672790; --ok:#12603e; --bad:#a31639; --warn:#764900; --unknown:#564b63;
    }
  }
  * { box-sizing: border-box; }
  body {
    margin: 0; padding: 0 0 4rem; background: var(--bg); color: var(--text);
    font: 16px/1.55 ui-sans-serif, -apple-system, "Segoe UI", Roboto, Helvetica, Arial, sans-serif;
  }
  main { max-width: 60rem; margin: 0 auto; padding: 0 1.25rem; }
  header { padding: 2.5rem 0 1.25rem; border-bottom: 1px solid var(--line); margin-bottom: 1.5rem; }
  h1 { font-size: 1.6rem; margin: 0 0 .35rem; letter-spacing: -.01em; }
  h2 { font-size: 1.05rem; margin: 2rem 0 .75rem; text-transform: uppercase; letter-spacing: .08em; color: var(--muted); }
  .sub { color: var(--muted); font-size: .9rem; }
  .verdict { background: var(--panel); border: 1px solid var(--line); border-left: 4px solid var(--muted); border-radius: 8px; padding: 1.1rem 1.25rem; margin: 1rem 0 1.5rem; }
  .verdict.broken { border-left-color: var(--bad); }
  .verdict.degraded { border-left-color: var(--warn); }
  .verdict.healthy { border-left-color: var(--ok); }
  .verdict.unknown { border-left-color: var(--unknown); }
  .status { font-weight: 700; text-transform: uppercase; letter-spacing: .08em; font-size: .8rem; }
  .status.broken { color: var(--bad); } .status.degraded { color: var(--warn); }
  .status.healthy { color: var(--ok); } .status.unknown { color: var(--unknown); }
  .sentence { font-size: 1.05rem; margin: .5rem 0 0; }
  .grid { display: grid; grid-template-columns: repeat(auto-fit, minmax(13rem, 1fr)); gap: .75rem; margin: 1rem 0; }
  .cell { background: var(--panel); border: 1px solid var(--line); border-radius: 8px; padding: .75rem .9rem; }
  .cell .k { color: var(--muted); font-size: .72rem; text-transform: uppercase; letter-spacing: .08em; }
  .cell .v { margin-top: .2rem; font-variant-numeric: tabular-nums; }
  table { width: 100%; border-collapse: collapse; background: var(--panel); border: 1px solid var(--line); border-radius: 8px; overflow: hidden; }
  th, td { text-align: left; padding: .5rem .7rem; border-bottom: 1px solid var(--line); font-size: .88rem; vertical-align: top; }
  th { color: var(--muted); font-weight: 600; text-transform: uppercase; font-size: .7rem; letter-spacing: .08em; }
  tr:last-child td { border-bottom: none; }
  td.time { white-space: nowrap; font-variant-numeric: tabular-nums; color: var(--muted); }
  code, .mono { font-family: ui-monospace, SFMono-Regular, Menlo, Consolas, monospace; font-size: .85em; }
  .badge { display: inline-block; padding: .1rem .45rem; border-radius: 999px; border: 1px solid var(--line); font-size: .72rem; color: var(--muted); }
  .note { color: var(--muted); font-size: .85rem; }
  footer { margin-top: 3rem; padding-top: 1rem; border-top: 1px solid var(--line); color: var(--muted); font-size: .8rem; }
  a { color: var(--accent); }
  main { overflow-wrap:anywhere; }
  .sentence { font-size:1.3rem; font-weight:550; }
  @media print {
    body {font-size:11pt; padding:0}
    tr, .verdict, .cell {break-inside:avoid}
    h2 {break-after:avoid}
    table {table-layout:fixed}
    td.time {white-space:normal}
  }
  @media(max-width:640px) {
    table {display:block;overflow:auto}
    td.time {white-space:normal}
  }
</style>
</head>
<body>
<main>
<header>
  <div class="mono" style="color:var(--accent)">LASTGASP / ABYSSAL</div>
  <h1>LastGasp incident</h1>
  <div class="sub mono">{{ .Incident.ID }} &middot; {{ .Incident.Layer }} &middot; {{ .Incident.Phase }} &middot; started {{ rfc .Incident.StartedAt }}</div>
</header>

{{ if .HasVerdict }}
<div class="verdict {{ .Verdict.Status }}">
  <div class="status {{ .Verdict.Status }}">{{ .Verdict.Status }}{{ if .Verdict.Confidence }} &middot; {{ .Verdict.Confidence }} confidence{{ end }}</div>
  <p class="sentence">{{ .Verdict.Verdict }}</p>
  {{ if .Verdict.NextStep }}<p><strong>Next step:</strong> {{ .Verdict.NextStep }}</p>{{ end }}
  {{ if .Verdict.RuledOut }}<p class="note">Ruled out: {{ list .Verdict.RuledOut }}</p>{{ end }}
  {{ if .Verdict.CoverageGap }}<p class="note">Part of this window was not watched, so the outcome cannot be proven.</p>{{ end }}
</div>
{{ else }}
<div class="verdict"><p class="sentence">No verdict was stored with this incident.</p></div>
{{ end }}

<div class="grid">
  <div class="cell"><div class="k">Incident</div><div class="v mono">{{ .Incident.ID }}</div></div>
  <div class="cell"><div class="k">Layer</div><div class="v">{{ .Incident.Layer }}</div></div>
  <div class="cell"><div class="k">Kind</div><div class="v">{{ .Incident.Kind }}</div></div>
  <div class="cell"><div class="k">Drops</div><div class="v">{{ .Incident.Drops }}</div></div>
  <div class="cell"><div class="k">Started</div><div class="v">{{ rfc .Incident.StartedAt }}</div></div>
  <div class="cell"><div class="k">Ended</div><div class="v">{{ if .Incident.EndedAt }}{{ rfc .Incident.EndedAt }}{{ else }}still open{{ end }}</div></div>
</div>

<h2>Evidence</h2>
{{ if .Verdict.Evidence }}
<table>
  <tr><th>Time</th><th>Layer</th><th>Signal</th><th>Detail</th><th>Ref</th></tr>
  {{ range .Verdict.Evidence }}
  <tr>
    <td class="time">{{ rfc .At }}</td>
    <td>{{ .Layer }}</td>
    <td>{{ .Kind }}</td>
    <td>{{ .Detail }}</td>
    <td class="mono">{{ .Ref }}</td>
  </tr>
  {{ end }}
</table>
{{ else }}
<p class="note">No evidence rows were stored with this incident.</p>
{{ end }}

<h2>Timeline</h2>
{{ if .Events }}
<table>
  <tr><th>Time</th><th>Layer</th><th>Event</th><th>Detail</th></tr>
  {{ range .Events }}
  <tr>
    <td class="time">{{ rfc .At }}</td>
    <td>{{ .Layer }}</td>
    <td>{{ .Kind }}</td>
    <td>{{ .Detail }}</td>
  </tr>
  {{ end }}
</table>
{{ else }}
<p class="note">The timeline is empty.</p>
{{ end }}

<h2>Packets</h2>
{{ if .HasCapture }}
<p class="note">{{ len .Packets }} packets are in <span class="mono">capture.pcapng</span> next to this report. Open that file in Wireshark to read them.{{ if .CaptureNote }} {{ .CaptureNote }}{{ end }}</p>
<table>
  <tr><th>Time</th><th>What</th><th>On the wire</th><th>Kept</th></tr>
  {{ range .Packets }}
  <tr>
    <td class="time">{{ rfc .At }}</td>
    <td>{{ .Summary }}{{ if .Note }} <span class="badge">{{ .Note }}</span>{{ end }}</td>
    <td>{{ .Length }} B</td>
    <td>{{ .Kept }} B</td>
  </tr>
  {{ end }}
</table>
{{ else }}
<p class="note">No packets were captured for this incident.</p>
{{ end }}

<footer>
  <p>Generated by {{ if .Tool }}{{ .Tool }}{{ else }}LastGasp{{ end }} on {{ rfc .CreatedAt }}.
  {{ if .Redacted }}This bundle was redacted: addresses, names and queries were replaced.{{ end }}</p>
  {{ if .Host.Hostname }}<p>Host: <span class="mono">{{ .Host.Hostname }}</span> ({{ .Host.OS }}{{ if .Host.Arch }}/{{ .Host.Arch }}{{ end }})</p>{{ end }}
  {{ range .Notes }}<p class="note">{{ . }}</p>{{ end }}
</footer>
</main>
</body>
</html>
`))
