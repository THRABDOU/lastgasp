package bundle

import (
	"archive/zip"
	"bufio"
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"time"

	"github.com/lanpus/lastgasp/internal/capture"
	"github.com/lanpus/lastgasp/internal/event"
	"github.com/lanpus/lastgasp/internal/store"
)

// ErrBadBundle means the file is not a bundle this binary can read.
var ErrBadBundle = errors.New("bundle: not a readable LastGasp bundle")

// Limits bound what a reader will accept. They exist because an imported
// bundle is hostile input: a zip bomb or a huge file must not be able to
// exhaust the machine.
type Limits struct {
	// MaxTotalBytes is the total uncompressed size of the bundle.
	// Default 256 MiB.
	MaxTotalBytes int64
	// MaxFileBytes is the size of one entry. Default 64 MiB.
	MaxFileBytes int64
	// MaxRatio is the largest allowed compression ratio of one entry.
	// Default 1000.
	MaxRatio int64
}

func (l Limits) withDefaults() Limits {
	if l.MaxTotalBytes <= 0 {
		l.MaxTotalBytes = 256 << 20
	}
	if l.MaxFileBytes <= 0 {
		l.MaxFileBytes = 64 << 20
	}
	if l.MaxRatio <= 0 {
		l.MaxRatio = 1000
	}
	return l
}

// ReadFile reads a bundle from a file.
func ReadFile(name string, limits Limits) (*Bundle, error) {
	f, err := os.Open(name)
	if err != nil {
		return nil, fmt.Errorf("bundle: open %s: %w", name, err)
	}
	defer f.Close()
	st, err := f.Stat()
	if err != nil {
		return nil, fmt.Errorf("bundle: stat %s: %w", name, err)
	}
	return Read(f, st.Size(), limits)
}

// Read reads a bundle.
func Read(r io.ReaderAt, size int64, limits Limits) (*Bundle, error) {
	limits = limits.withDefaults()
	if size <= 0 {
		return nil, fmt.Errorf("%w: the file is empty", ErrBadBundle)
	}
	zr, err := zip.NewReader(r, size)
	if err != nil {
		return nil, fmt.Errorf("%w: %v", ErrBadBundle, err)
	}

	var (
		manifestRaw []byte
		incidentRaw []byte
		eventsRaw   []byte
		reportRaw   []byte
		captureRaw  []byte
		hasCapture  bool
		total       int64
	)
	for _, f := range zr.File {
		name := f.Name
		if err := cleanName(name); err != nil {
			return nil, fmt.Errorf("%w: %v", ErrBadBundle, err)
		}
		if !safeName(name) {
			// Unknown entries are ignored rather than fatal: a newer bundle
			// may carry extras this binary does not need. But nothing is
			// written to disk, so an unknown name cannot do harm.
			continue
		}
		if f.UncompressedSize64 > uint64(limits.MaxFileBytes) {
			return nil, fmt.Errorf("%w: %s is too big (%d bytes)", ErrBadBundle, name, f.UncompressedSize64)
		}
		total += int64(f.UncompressedSize64)
		if total > limits.MaxTotalBytes {
			return nil, fmt.Errorf("%w: the bundle is too big", ErrBadBundle)
		}
		if f.CompressedSize64 > 0 {
			ratio := int64(f.UncompressedSize64) / int64(f.CompressedSize64)
			if ratio > limits.MaxRatio {
				return nil, fmt.Errorf("%w: %s is compressed %d times too much", ErrBadBundle, name, ratio)
			}
		}
		data, err := readEntry(f, limits.MaxFileBytes)
		if err != nil {
			return nil, err
		}
		switch name {
		case EntryManifest:
			manifestRaw = data
		case EntryIncident:
			incidentRaw = data
		case EntryEvents:
			eventsRaw = data
		case EntryReport:
			reportRaw = data
		case EntryCapture:
			captureRaw = data
			hasCapture = true
		}
	}
	if manifestRaw == nil {
		return nil, fmt.Errorf("%w: no manifest", ErrBadBundle)
	}

	var manifest Manifest
	if err := json.Unmarshal(manifestRaw, &manifest); err != nil {
		return nil, fmt.Errorf("%w: manifest: %v", ErrBadBundle, err)
	}
	if manifest.Format != Format {
		return nil, fmt.Errorf("%w: format %q is not %q", ErrBadBundle, manifest.Format, Format)
	}
	if incidentRaw == nil {
		return nil, fmt.Errorf("%w: no incident", ErrBadBundle)
	}

	b := &Bundle{Manifest: manifest, Report: reportRaw, HasCapture: hasCapture}
	if err := json.Unmarshal(incidentRaw, &b.Incident); err != nil {
		return nil, fmt.Errorf("%w: incident: %v", ErrBadBundle, err)
	}
	if manifest.IncidentID != "" && manifest.IncidentID != b.Incident.ID {
		return nil, fmt.Errorf("%w: the manifest and the incident disagree about the id", ErrBadBundle)
	}
	if err := checkHashes(manifest, map[string][]byte{
		EntryIncident: incidentRaw,
		EntryEvents:   eventsRaw,
		EntryReport:   reportRaw,
		EntryCapture:  captureRaw,
	}); err != nil {
		return nil, err
	}
	events, err := decodeEvents(eventsRaw)
	if err != nil {
		return nil, err
	}
	b.Events = events
	if hasCapture {
		packets, err := capture.ReadPcapng(bytes.NewReader(captureRaw))
		if err != nil {
			return nil, fmt.Errorf("%w: capture: %v", ErrBadBundle, err)
		}
		b.Packets = packets
	}
	return b, nil
}

// checkHashes verifies that every file listed in the manifest is the file
// that is in the archive.
func checkHashes(manifest Manifest, contents map[string][]byte) error {
	for _, f := range manifest.Files {
		data, ok := contents[f.Name]
		if !ok {
			return fmt.Errorf("%w: %s is listed in the manifest but missing", ErrBadBundle, f.Name)
		}
		if int64(len(data)) != f.Bytes {
			return fmt.Errorf("%w: %s has %d bytes, the manifest says %d", ErrBadBundle, f.Name, len(data), f.Bytes)
		}
		if f.SHA256 != "" && hashBytes(data) != f.SHA256 {
			return fmt.Errorf("%w: %s does not match its hash", ErrBadBundle, f.Name)
		}
	}
	return nil
}

// readEntry reads one entry, refusing to read more than the limit.
func readEntry(f *zip.File, limit int64) ([]byte, error) {
	rc, err := f.Open()
	if err != nil {
		return nil, fmt.Errorf("%w: open %s: %v", ErrBadBundle, f.Name, err)
	}
	defer rc.Close()
	data, err := io.ReadAll(io.LimitReader(rc, limit+1))
	if err != nil {
		return nil, fmt.Errorf("%w: read %s: %v", ErrBadBundle, f.Name, err)
	}
	if int64(len(data)) > limit {
		return nil, fmt.Errorf("%w: %s is too big", ErrBadBundle, f.Name)
	}
	return data, nil
}

// decodeEvents reads the events.jsonl file.
func decodeEvents(data []byte) ([]event.Event, error) {
	if len(data) == 0 {
		return nil, nil
	}
	var out []event.Event
	sc := bufio.NewScanner(bytes.NewReader(data))
	sc.Buffer(make([]byte, 0, 64*1024), 8<<20)
	for sc.Scan() {
		line := sc.Bytes()
		if len(line) == 0 {
			continue
		}
		var ev event.Event
		if err := json.Unmarshal(line, &ev); err != nil {
			return nil, fmt.Errorf("%w: event: %v", ErrBadBundle, err)
		}
		out = append(out, ev)
	}
	if err := sc.Err(); err != nil {
		return nil, fmt.Errorf("%w: events: %v", ErrBadBundle, err)
	}
	return out, nil
}

// IncidentSummary is the short description of a bundle, used by the CLI.
type IncidentSummary struct {
	ID        string    `json:"id"`
	Kind      string    `json:"kind"`
	Layer     string    `json:"layer"`
	Phase     string    `json:"phase"`
	StartedAt time.Time `json:"started_at"`
	EndedAt   time.Time `json:"ended_at,omitempty"`
	Redacted  bool      `json:"redacted"`
	Events    int       `json:"events"`
	Packets   int       `json:"packets"`
	HasReport bool      `json:"has_report"`
}

// Summary describes the bundle in a few lines.
func (b *Bundle) Summary() IncidentSummary {
	return IncidentSummary{
		ID:        b.Incident.ID,
		Kind:      b.Incident.Kind,
		Layer:     b.Incident.Layer,
		Phase:     b.Incident.Phase,
		StartedAt: b.Incident.StartedAt,
		EndedAt:   b.Incident.EndedAt,
		Redacted:  b.Manifest.Redacted,
		Events:    len(b.Events),
		Packets:   len(b.Packets),
		HasReport: len(b.Report) > 0,
	}
}

// Verdict decodes the stored verdict of the incident.
func (b *Bundle) Verdict() (json.RawMessage, error) {
	if len(b.Incident.Verdict) == 0 {
		return json.RawMessage(`{}`), nil
	}
	return b.Incident.Verdict, nil
}

// Incident returns the stored incident.
func (b *Bundle) IncidentRecord() store.Incident { return b.Incident }
