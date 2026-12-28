// Package bundle exports and imports one incident as a single file.
//
// A bundle is a zip with a fixed set of entries:
//
//	manifest.json   the format version, the host facts and the hashes
//	incident.json   the incident and its verdict
//	events.jsonl    the whole timeline, one event per line
//	capture.pcapng  the packets of the freeze window
//	report.html     a self-contained report that opens in any browser
//
// The format is boring on purpose: a friend can unzip the file and read the
// timeline with any text editor, and the hashes in the manifest say whether
// the file is the one the recorder wrote.
//
// Reading a bundle is defensive: an imported file is hostile input. The
// reader only accepts the known entry names, refuses absurd sizes and
// compression ratios, and checks every hash.
package bundle

import (
	"archive/zip"
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"os"
	"path"
	"sort"
	"strings"
	"time"

	"github.com/lanpus/lastgasp/internal/capture"
	"github.com/lanpus/lastgasp/internal/event"
	"github.com/lanpus/lastgasp/internal/store"
)

// Format is the version of the bundle format. A reader that does not know
// the version refuses the file instead of guessing.
const Format = "lastgasp.bundle.v1"

// Entry names. The list is an allowlist: nothing else is ever read.
const (
	EntryManifest = "manifest.json"
	EntryIncident = "incident.json"
	EntryEvents   = "events.jsonl"
	EntryCapture  = "capture.pcapng"
	EntryReport   = "report.html"
)

// HostInfo describes the machine the incident happened on. It is the only
// personal information in a bundle, and --redact removes it.
type HostInfo struct {
	Hostname string `json:"hostname,omitempty"`
	OS       string `json:"os,omitempty"`
	Arch     string `json:"arch,omitempty"`
	Version  string `json:"lastgasp_version,omitempty"`
}

// FileInfo describes one entry of the bundle.
type FileInfo struct {
	Name   string `json:"name"`
	SHA256 string `json:"sha256"`
	Bytes  int64  `json:"bytes"`
}

// Manifest is the index of a bundle.
type Manifest struct {
	Format     string     `json:"format"`
	CreatedAt  time.Time  `json:"created_at"`
	Tool       string     `json:"tool"`
	IncidentID string     `json:"incident_id"`
	Redacted   bool       `json:"redacted"`
	Host       HostInfo   `json:"host"`
	Files      []FileInfo `json:"files"`
	Notes      []string   `json:"notes,omitempty"`
}

// Bundle is one incident, ready to be written or freshly read.
type Bundle struct {
	Manifest   Manifest
	Incident   store.Incident
	Events     []event.Event
	Packets    []capture.Packet
	Report     []byte
	HasCapture bool
}

// Options tune the writer.
type Options struct {
	// CreatedAt is the timestamp of the bundle. Default: now.
	CreatedAt time.Time
	// Tool names the writer in the manifest.
	Tool string
	// Host describes the machine.
	Host HostInfo
	// Redacted reports that identifying information was removed.
	Redacted bool
	// Notes are free-form remarks shown in the report.
	Notes []string
}

// Write writes the bundle as a zip file.
func Write(w io.Writer, b *Bundle, opts Options) error {
	if b == nil {
		return fmt.Errorf("bundle: nothing to write")
	}
	if opts.CreatedAt.IsZero() {
		opts.CreatedAt = time.Now().UTC()
	}
	if opts.Tool == "" {
		opts.Tool = "lastgasp"
	}

	incidentJSON, err := json.MarshalIndent(b.Incident, "", "  ")
	if err != nil {
		return fmt.Errorf("bundle: encode incident: %w", err)
	}
	var eventsJSON bytes.Buffer
	for _, ev := range b.Events {
		line, err := json.Marshal(ev)
		if err != nil {
			return fmt.Errorf("bundle: encode event: %w", err)
		}
		eventsJSON.Write(line)
		eventsJSON.WriteByte('\n')
	}
	var captureBuf bytes.Buffer
	if b.HasCapture {
		var filter string
		if len(b.Packets) > 0 {
			filter = b.Packets[0].Profile
		}
		if err := capture.WritePcapng(&captureBuf, b.Packets, capture.PcapngOptions{
			Comment:   fmt.Sprintf("LastGasp incident %s", b.Incident.ID),
			Filter:    filter,
			Interface: firstIface(b.Packets),
		}); err != nil {
			return fmt.Errorf("bundle: encode capture: %w", err)
		}
	}

	entries := []struct {
		name string
		data []byte
	}{
		{EntryIncident, incidentJSON},
		{EntryEvents, eventsJSON.Bytes()},
		{EntryReport, b.Report},
	}
	if b.HasCapture {
		entries = append(entries, struct {
			name string
			data []byte
		}{EntryCapture, captureBuf.Bytes()})
	}

	manifest := Manifest{
		Format:     Format,
		CreatedAt:  opts.CreatedAt.UTC(),
		Tool:       opts.Tool,
		IncidentID: b.Incident.ID,
		Redacted:   opts.Redacted,
		Host:       opts.Host,
		Notes:      opts.Notes,
	}
	if opts.Redacted {
		// A redacted bundle never names the machine it came from.
		manifest.Host.Hostname = ""
	}
	for _, e := range entries {
		manifest.Files = append(manifest.Files, FileInfo{
			Name:   e.name,
			SHA256: hashBytes(e.data),
			Bytes:  int64(len(e.data)),
		})
	}
	sort.Slice(manifest.Files, func(i, j int) bool { return manifest.Files[i].Name < manifest.Files[j].Name })
	manifestJSON, err := json.MarshalIndent(manifest, "", "  ")
	if err != nil {
		return fmt.Errorf("bundle: encode manifest: %w", err)
	}

	zw := zip.NewWriter(w)
	write := func(name string, data []byte) error {
		hdr := &zip.FileHeader{Name: name, Method: zip.Deflate}
		fw, err := zw.CreateHeader(hdr)
		if err != nil {
			return fmt.Errorf("bundle: create %s: %w", name, err)
		}
		if _, err := fw.Write(data); err != nil {
			return fmt.Errorf("bundle: write %s: %w", name, err)
		}
		return nil
	}
	if err := write(EntryManifest, manifestJSON); err != nil {
		return err
	}
	for _, e := range entries {
		if err := write(e.name, e.data); err != nil {
			return err
		}
	}
	if err := zw.Close(); err != nil {
		return fmt.Errorf("bundle: close zip: %w", err)
	}
	return nil
}

// WriteFile writes the bundle to a file.
func WriteFile(path string, b *Bundle, opts Options) error {
	f, err := os.Create(path)
	if err != nil {
		return fmt.Errorf("bundle: create %s: %w", path, err)
	}
	defer f.Close()
	if err := Write(f, b, opts); err != nil {
		return err
	}
	return f.Close()
}

func firstIface(pkts []capture.Packet) string {
	for _, p := range pkts {
		if p.Iface != "" {
			return p.Iface
		}
	}
	return ""
}

func hashBytes(b []byte) string {
	sum := sha256.Sum256(b)
	return hex.EncodeToString(sum[:])
}

// safeName reports whether an entry name is one of the known entries. The
// reader only accepts these names, so a bundle can never write outside its
// own directory.
func safeName(name string) bool {
	switch name {
	case EntryManifest, EntryIncident, EntryEvents, EntryCapture, EntryReport:
		return true
	}
	return false
}

// cleanName rejects names that try to escape the archive.
func cleanName(name string) error {
	if name != path.Clean(name) || strings.ContainsAny(name, `/\`) || strings.HasPrefix(name, "..") {
		return fmt.Errorf("bundle: entry %q has an unsafe path", name)
	}
	return nil
}
