package bundle

import (
	"encoding/json"
	"fmt"
	"strings"

	"github.com/lanpus/lastgasp/internal/capture"
	"github.com/lanpus/lastgasp/internal/event"
)

// RedactOptions says what to hide.
type RedactOptions struct {
	// Host is the host information of the bundle. The host name is removed.
	Host HostInfo
	// Extra lists further secrets: the Wi-Fi name, internal host names, the
	// domain of the network.
	Extra []string
}

// Redact returns a redacted copy of the bundle.
//
// The redaction covers the three places where a secret can hide: the capture
// (the bytes on the wire), the timeline (the events) and the report (the
// text a human reads). The same table is used for all three, so the report
// and the capture agree about what a host is called.
func Redact(b *Bundle, opts RedactOptions) (*Bundle, error) {
	if b == nil {
		return nil, fmt.Errorf("bundle: nothing to redact")
	}
	r := capture.NewRedactor()
	r.AddText(opts.Host.Hostname)
	for _, s := range opts.Extra {
		r.AddText(s)
	}
	// The network identity of the incident holds the gateway MAC and the
	// address: it goes too.
	if b.Incident.Network != "" {
		r.AddText(b.Incident.Network)
	}

	out := &Bundle{
		Manifest:   b.Manifest,
		HasCapture: b.HasCapture,
	}

	// The packets go first: reading them teaches the redactor the DNS names
	// and the addresses on the wire, so the timeline and the report that
	// follow replace the same names with the same pseudonyms.
	for _, p := range b.Packets {
		q := p
		if q.Iface != "" {
			q.Iface = r.Name(q.Iface)
		}
		q.Data = r.Frame(p.Data)
		out.Packets = append(out.Packets, q)
	}

	out.Manifest.Redacted = true
	out.Manifest.Host.Hostname = ""
	out.Manifest.Notes = redactStrings(r, b.Manifest.Notes)

	incident := b.Incident
	if len(incident.Verdict) > 0 {
		incident.Verdict = json.RawMessage(r.Text(string(incident.Verdict)))
	}
	incident.Network = r.Text(incident.Network)
	incident.CloseReason = r.Text(incident.CloseReason)
	out.Incident = incident

	for _, ev := range b.Events {
		raw, err := json.Marshal(ev)
		if err != nil {
			return nil, fmt.Errorf("bundle: redact event: %w", err)
		}
		var redacted event.Event
		if err := json.Unmarshal([]byte(r.Text(string(raw))), &redacted); err != nil {
			return nil, fmt.Errorf("bundle: redact event: %w", err)
		}
		out.Events = append(out.Events, redacted)
	}
	// A report that was rendered before the redaction is scrubbed too; the
	// export path renders it again from the redacted data.
	out.Report = RedactHTML(r, b.Report)
	return out, nil
}

// redactStrings redacts every string of a list.
func redactStrings(r *capture.Redactor, in []string) []string {
	if len(in) == 0 {
		return nil
	}
	out := make([]string, 0, len(in))
	for _, s := range in {
		out = append(out, r.Text(s))
	}
	return out
}

// RedactHTML rewrites the secrets of a report that was rendered before the
// redaction pass. The export path renders the report after the redaction, so
// this is only needed for reports that were built elsewhere.
func RedactHTML(r *capture.Redactor, html []byte) []byte {
	if len(html) == 0 {
		return html
	}
	return []byte(r.Text(string(html)))
}

// SecretsOf returns every secret the redactor knows about. The leak test
// greps the bundle for these strings.
func SecretsOf(r *capture.Redactor) []string {
	secrets := r.Secrets()
	out := make([]string, 0, len(secrets))
	for _, s := range secrets {
		if strings.TrimSpace(s) == "" {
			continue
		}
		out = append(out, s)
	}
	return out
}
