package daemon

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"sync"
	"time"

	"github.com/lanpus/lastgasp/internal/capture"
	"github.com/lanpus/lastgasp/internal/event"
	"github.com/lanpus/lastgasp/internal/priv"
	"github.com/lanpus/lastgasp/internal/store"
)

// CaptureConfig turns the flight recorder on and bounds it.
//
// The recorder is off by default: capturing traffic is a decision, not a
// default. When it is on it keeps a rolling ring in memory and freezes the
// packets of every incident into a pcapng file.
type CaptureConfig struct {
	// Enabled turns the capture on.
	Enabled bool
	// Interface is the interface to capture on. Empty means the interface
	// of the default route.
	Interface string
	// Profile decides which packets are kept. Default: minimal.
	Profile capture.Profile
	// Promiscuous asks the kernel for every frame on the wire. Off by
	// default: the recorder watches this machine, not the network.
	Promiscuous bool
	// EvidenceDir is where the pcapng files are written. Default: an
	// "evidence" directory next to the database.
	EvidenceDir string
	// RingBytes is the memory budget of the rolling ring. Default 64 MiB.
	RingBytes int64
	// RingAge is how far back the ring reaches. Default 10 minutes.
	RingAge time.Duration
	// DiskBytes is a separate opt-in budget for rolling pcapng files.
	DiskBytes    int64
	SegmentBytes int64
	// Before is how much history before the first failure is frozen.
	// Default 2 minutes.
	Before time.Duration
	// After is how much of the recovery is frozen. Default 2 minutes.
	After time.Duration
	// MaxWindowBytes caps one frozen window. Default 16 MiB.
	MaxWindowBytes int64
}

func (c CaptureConfig) withDefaults(dbPath string) CaptureConfig {
	if c.Profile.String() == "" {
		c.Profile = capture.ProfileMinimal
	}
	if c.RingBytes <= 0 {
		c.RingBytes = 64 << 20
	}
	if c.RingAge <= 0 {
		c.RingAge = 10 * time.Minute
	}
	if c.Before <= 0 {
		c.Before = 2 * time.Minute
	}
	if c.After <= 0 {
		c.After = 2 * time.Minute
	}
	if c.MaxWindowBytes <= 0 {
		c.MaxWindowBytes = 16 << 20
	}
	if c.DiskBytes > 0 && c.SegmentBytes == 0 {
		c.SegmentBytes = min(c.DiskBytes, 16<<20)
	}
	if c.EvidenceDir == "" {
		dir := filepath.Dir(dbPath)
		if dir == "" {
			dir = "."
		}
		c.EvidenceDir = filepath.Join(dir, "evidence")
	}
	return c
}

// CaptureSource yields raw frames. The real source is the privileged packet
// socket; a test can inject its own.
type CaptureSource interface {
	// Read returns the next frame and the time it was captured.
	Read() ([]byte, time.Time, error)
	// Close stops the source.
	Close() error
	// Iface returns the interface the frames come from.
	Iface() string
}

// CaptureStatus reports what the flight recorder is doing. A capture that
// silently fails is worse than no capture, so its state is always visible.
type CaptureStatus struct {
	Enabled     bool                `json:"enabled"`
	Running     bool                `json:"running"`
	Interface   string              `json:"interface,omitempty"`
	Promiscuous bool                `json:"promiscuous"`
	Profile     string              `json:"profile"`
	EvidenceDir string              `json:"evidence_dir,omitempty"`
	Ring        capture.Stats       `json:"ring"`
	Files       int64               `json:"files"`
	Errors      uint64              `json:"errors"`
	LastError   string              `json:"last_error,omitempty"`
	KernelDrop  uint64              `json:"kernel_drops,omitempty"`
	Disk        *capture.DiskStatus `json:"disk,omitempty"`
}

// captureManager owns the ring, the capture source and the frozen windows.
type captureManager struct {
	cfg   CaptureConfig
	ring  *capture.Ring
	disk  *capture.DiskWriter
	now   func() time.Time
	store *store.Store

	mu       sync.Mutex
	running  bool
	iface    string
	promisc  bool
	files    int64
	errors   uint64
	lastErr  string
	lastDrop uint64

	// frozen remembers the last window written per incident, so an incident
	// that is updated while it closes is written once per change.
	frozen  map[string]int64
	pending map[string]store.Incident
	wake    chan struct{}
}

func newCaptureManager(cfg CaptureConfig, now func() time.Time, st *store.Store) *captureManager {
	m := &captureManager{
		cfg:     cfg,
		ring:    capture.NewRing(capture.RingConfig{MaxBytes: cfg.RingBytes, MaxAge: cfg.RingAge}, now),
		now:     now,
		store:   st,
		frozen:  map[string]int64{},
		pending: make(map[string]store.Incident),
		wake:    make(chan struct{}, 1),
	}
	if cfg.DiskBytes > 0 {
		disk, err := capture.OpenDisk(capture.DiskConfig{
			Dir:          filepath.Join(cfg.EvidenceDir, "rolling"),
			MaxBytes:     cfg.DiskBytes,
			SegmentBytes: cfg.SegmentBytes,
			Profile:      cfg.Profile,
			CheckSpace:   st.CheckRollingSpace,
			Protected: func(from, to time.Time) (bool, error) {
				ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
				defer cancel()
				return st.ProtectSegment(ctx, from, to, cfg.Before, cfg.After)
			},
		})
		if err != nil {
			m.fail(fmt.Errorf("capture: rolling disk unavailable: %w", err))
		} else {
			m.disk = disk
		}
	}
	return m
}

// status returns the capture counters.
func (m *captureManager) status() CaptureStatus {
	if m == nil {
		return CaptureStatus{}
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	st := CaptureStatus{
		Enabled:     true,
		Running:     m.running,
		Interface:   m.iface,
		Promiscuous: m.promisc,
		Profile:     m.cfg.Profile.String(),
		EvidenceDir: m.cfg.EvidenceDir,
		Ring:        m.ring.Stats(),
		Files:       m.files,
		Errors:      m.errors,
		LastError:   m.lastErr,
		KernelDrop:  m.lastDrop,
	}
	if m.disk != nil {
		status := m.disk.Status()
		st.Disk = &status
	}
	return st
}

func (m *captureManager) fail(err error) {
	if m == nil || err == nil {
		return
	}
	m.mu.Lock()
	m.errors++
	m.lastErr = err.Error()
	m.mu.Unlock()
}

// runCapture reads frames until the context is done. It is the only place
// that touches the privileged socket.
func (d *Daemon) runCapture(ctx context.Context, src CaptureSource) {
	if src == nil {
		var err error
		src, err = d.openCaptureSocket(ctx)
		if err != nil {
			d.capture.fail(err)
			return
		}
	}
	defer src.Close()

	// A blocking read has to be interrupted when the daemon stops: closing
	// the source is the only portable way to do it.
	done := make(chan struct{})
	defer close(done)
	go func() {
		select {
		case <-ctx.Done():
			_ = src.Close()
		case <-done:
		}
	}()

	d.capture.mu.Lock()
	d.capture.running = true
	d.capture.iface = src.Iface()
	d.capture.mu.Unlock()

	for {
		data, at, err := src.Read()
		if err != nil {
			if ctx.Err() != nil || errors.Is(err, os.ErrClosed) {
				break
			}
			if errors.Is(err, priv.ErrNoPacket) {
				// The socket read timed out: a normal way to notice that
				// the daemon wants to stop. Look at the context and retry.
				continue
			}
			d.capture.fail(err)
			// A read error that repeats would spin; a short pause keeps the
			// recorder alive without hiding the problem.
			select {
			case <-ctx.Done():
				break
			case <-time.After(200 * time.Millisecond):
			}
			continue
		}
		d.captureFrame(data, at, src.Iface())
	}

	d.capture.mu.Lock()
	d.capture.running = false
	d.capture.mu.Unlock()
}

// openCaptureSocket waits for the active interface and opens the packet
// socket on it.
func (d *Daemon) openCaptureSocket(ctx context.Context) (CaptureSource, error) {
	iface := d.capture.cfg.Interface
	for iface == "" {
		d.mu.RLock()
		iface = d.activeIface
		d.mu.RUnlock()
		if iface != "" {
			break
		}
		select {
		case <-ctx.Done():
			return nil, ctx.Err()
		case <-time.After(500 * time.Millisecond):
		}
	}
	sock, err := priv.OpenCapture(iface, d.capture.cfg.Promiscuous)
	if err != nil {
		return nil, fmt.Errorf("capture: %w", err)
	}
	return sock, nil
}

// captureFrame applies the profile to one frame and stores what is worth
// keeping in the ring.
func (d *Daemon) captureFrame(data []byte, at time.Time, iface string) {
	if d.capture == nil || len(data) == 0 {
		return
	}
	decision := d.capture.cfg.Profile.Decide(data)
	if decision.Action == capture.ActionDrop {
		d.capture.ring.Filtered()
		return
	}
	keep := len(data)
	if decision.Action == capture.ActionKeepHeaders {
		if decision.Keep <= 0 || decision.Keep > len(data) {
			d.capture.ring.Filtered()
			return
		}
		keep = decision.Keep
	}
	p := capture.Packet{At: at, Data: append([]byte(nil), data[:keep]...), OrigLen: len(data), Iface: iface, Note: decision.Reason}
	d.capture.ring.Write(p)
	if d.capture.disk != nil {
		d.capture.disk.Enqueue(p)
	}
}

// scheduleCapture keeps the detector independent of post-recovery waiting and
// disk latency. A flap replaces the pending window for the same incident.
func (d *Daemon) scheduleCapture(inc store.Incident) {
	m := d.capture
	m.mu.Lock()
	if inc.Phase == store.IncidentOpen {
		delete(m.pending, inc.ID)
	} else {
		m.pending[inc.ID] = inc
	}
	m.mu.Unlock()
	select {
	case m.wake <- struct{}{}:
	default:
	}
}

func (d *Daemon) runFreezer(ctx context.Context) {
	m := d.capture
	for ctx.Err() == nil {
		next := d.freezePending(false)
		if next.IsZero() {
			select {
			case <-ctx.Done():
			case <-m.wake:
			}
			continue
		}
		timer := time.NewTimer(next.Sub(d.now()))
		select {
		case <-timer.C:
		case <-ctx.Done():
		case <-m.wake:
		}
		timer.Stop()
	}
}

// On shutdown, finish any windows that could not reach their deadline. The
// saved evidence explicitly records a shortened follow-up.
func (d *Daemon) freezePending(shutdown bool) time.Time {
	m := d.capture
	now := d.now()
	var next time.Time
	var ready []store.Incident
	m.mu.Lock()
	for id, inc := range m.pending {
		deadline := captureDeadline(inc, m.cfg.After)
		if shutdown || !deadline.After(now) {
			ready = append(ready, inc)
			delete(m.pending, id)
		} else if next.IsZero() || deadline.Before(next) {
			next = deadline
		}
	}
	m.mu.Unlock()
	for _, inc := range ready {
		ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
		current, ok, err := d.st.IncidentByID(ctx, inc.ID)
		if err != nil {
			m.fail(err)
		} else if ok && current.Phase != store.IncidentOpen && current.ClosedAt.Equal(inc.ClosedAt) {
			d.captureIncident(ctx, current)
		}
		cancel()
	}
	return next
}

func captureDeadline(inc store.Incident, after time.Duration) time.Time {
	closed := inc.ClosedAt
	if closed.IsZero() {
		closed = inc.EndedAt
	}
	return closed.Add(after)
}

// captureIncident freezes the packets of an incident.
//
// The window runs from two minutes before the first failure to two minutes
// after the recovery. A long incident keeps its head and its tail and records
// what was cut, so the file never pretends to be complete when it is not.
func (d *Daemon) captureIncident(ctx context.Context, inc store.Incident) {
	if d.capture == nil {
		return
	}
	if inc.Phase == store.IncidentOpen {
		return
	}
	closedAt := inc.ClosedAt
	if closedAt.IsZero() {
		closedAt = inc.EndedAt
	}
	if closedAt.IsZero() {
		closedAt = d.now()
	}
	key := inc.ID
	d.capture.mu.Lock()
	last, seen := d.capture.frozen[key]
	if seen && last == closedAt.UnixMilli() {
		d.capture.mu.Unlock()
		return
	}
	d.capture.frozen[key] = closedAt.UnixMilli()
	d.capture.mu.Unlock()

	from := inc.StartedAt.Add(-d.capture.cfg.Before)
	to := closedAt.Add(d.capture.cfg.After)
	now := d.now()
	early := now.Before(to)
	if early {
		to = now
	}
	cfg := capture.FreezeConfig{
		Before:   d.capture.cfg.Before,
		After:    d.capture.cfg.After,
		MaxBytes: d.capture.cfg.MaxWindowBytes,
	}
	freeze := d.capture.ring.Freeze(from, to, cfg)
	if d.capture.disk != nil && (freeze.MissingStart || len(freeze.Packets) == 0) {
		saved, err := d.capture.disk.Freeze(ctx, from, to, cfg)
		if err != nil {
			d.capture.fail(fmt.Errorf("capture: read rolling history: %w", err))
		} else if saved.TotalPackets > freeze.TotalPackets {
			freeze = saved
		}
	}
	if len(freeze.Packets) == 0 {
		return
	}

	if err := os.MkdirAll(d.capture.cfg.EvidenceDir, 0o750); err != nil {
		d.capture.fail(fmt.Errorf("capture: evidence directory: %w", err))
		return
	}
	// Allow for the pcapng headers, padding and per-packet metadata.
	estimate := int64(freeze.Bytes) + int64(len(freeze.Packets))*64 + 4096
	checkSpace := d.st.CheckEvidenceSpace
	if d.capture.disk != nil {
		checkSpace = d.st.CheckRollingSpace
	}
	if err := checkSpace(d.capture.cfg.EvidenceDir, estimate); err != nil {
		d.capture.fail(err)
		return
	}
	path := filepath.Join(d.capture.cfg.EvidenceDir, inc.ID+".pcapng")
	f, err := os.CreateTemp(d.capture.cfg.EvidenceDir, ".incident-*.part")
	if err != nil {
		d.capture.fail(fmt.Errorf("capture: create evidence file: %w", err))
		return
	}
	defer os.Remove(f.Name())
	opts := capture.PcapngOptions{
		Interface: d.capture.cfg.Interface,
		Comment:   fmt.Sprintf("LastGasp incident %s (%s)", inc.ID, inc.Layer),
		Filter:    d.capture.cfg.Profile.String() + " profile",
	}
	if opts.Interface == "" {
		opts.Interface = freeze.Packets[0].Iface
	}
	if err := capture.WritePcapng(f, freeze.Packets, opts); err != nil {
		f.Close()
		d.capture.fail(err)
		return
	}
	if err := errors.Join(f.Sync(), f.Close()); err != nil {
		d.capture.fail(fmt.Errorf("capture: close evidence file: %w", err))
		return
	}
	sum, size, err := fileHash(f.Name())
	if err != nil {
		d.capture.fail(err)
		return
	}
	if err := os.Rename(f.Name(), path); err != nil {
		d.capture.fail(fmt.Errorf("capture: publish evidence: %w", err))
		return
	}
	note := freeze.Note()
	if early {
		if note != "" {
			note += ". "
		}
		note += "recording ended before the post-recovery window was complete"
	}
	ev := store.Evidence{
		IncidentID: inc.ID,
		Kind:       store.EvidenceCapture,
		Path:       path,
		SHA256:     sum,
		Bytes:      size,
		From:       freeze.From,
		To:         freeze.To,
		Packets:    len(freeze.Packets),
		Truncated:  freeze.Capped || early,
		CutNote:    note,
		CreatedAt:  d.now(),
	}
	if err := d.st.UpsertEvidence(ctx, ev); err != nil {
		d.capture.fail(err)
		return
	}
	d.capture.mu.Lock()
	d.capture.files++
	d.capture.mu.Unlock()
}

// fileHash returns the SHA-256 and the size of a file.
func fileHash(path string) (string, int64, error) {
	b, err := os.ReadFile(path)
	if err != nil {
		return "", 0, fmt.Errorf("capture: read evidence file: %w", err)
	}
	sum := sha256.Sum256(b)
	return hex.EncodeToString(sum[:]), int64(len(b)), nil
}

// captureEvents returns the capture events of the timeline, so the report can
// show what the recorder saw around the incident.
func (d *Daemon) captureEvents(ctx context.Context, inc store.Incident) []event.Event {
	events, err := d.st.IncidentEvidence(ctx, inc)
	if err != nil {
		return nil
	}
	return events
}
