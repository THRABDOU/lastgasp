package daemon

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/lanpus/lastgasp/internal/capture"
	"github.com/lanpus/lastgasp/internal/detect"
	"github.com/lanpus/lastgasp/internal/event"
	"github.com/lanpus/lastgasp/internal/platform"
	"github.com/lanpus/lastgasp/internal/probe"
	"github.com/lanpus/lastgasp/internal/store"
	"github.com/lanpus/lastgasp/internal/watch"
)

type reconnectSource struct {
	iface  string
	fail   bool
	closed atomic.Bool
}

func (s *reconnectSource) Iface() string { return s.iface }
func (s *reconnectSource) Close() error {
	s.closed.Store(true)
	return nil
}
func (s *reconnectSource) Read() ([]byte, time.Time, error) {
	if s.fail {
		return nil, time.Time{}, errors.New("adapter disconnected")
	}
	time.Sleep(5 * time.Millisecond)
	return nil, time.Time{}, platform.ErrNoPacket
}

func TestCaptureReopensAfterFailureAndAdapterChange(t *testing.T) {
	opts := fastOptions(t)
	opts.Capture.Enabled = true
	host := platform.Native()
	host.Capabilities.Capture = "test"
	opts.Host = &host
	opened := make(chan *reconnectSource, 10)
	var attempts int
	host.OpenCapture = func(name string, promisc bool) (platform.FrameSource, error) {
		attempts++
		if attempts == 1 {
			return nil, errors.New("permission denied")
		}
		src := &reconnectSource{iface: name, fail: attempts == 2}
		opened <- src
		return src, nil
	}
	r := startDaemon(t, opts)
	next := func(want string) *reconnectSource {
		t.Helper()
		select {
		case src := <-opened:
			if src.iface != want {
				t.Fatalf("opened %q, want %q", src.iface, want)
			}
			return src
		case <-time.After(3 * time.Second):
			t.Fatal("capture did not reopen")
			return nil
		}
	}
	failed := next("eth0")
	first := next("eth0")
	if !failed.closed.Load() || r.d.capture.status().Errors < 2 {
		t.Fatal("failed handle or open error was lost")
	}
	snap := baseSnap()
	snap.Interfaces[0].Name = "Wi-Fi"
	snap.DefaultRoute.Iface = "Wi-Fi"
	opts.Snapshotter.(*fakeSnapshotter).set(snap)
	second := next("Wi-Fi")
	if !first.closed.Load() {
		t.Fatal("old adapter retained after route change")
	}
	snap.Interfaces = append([]watch.Iface(nil), snap.Interfaces...)
	snap.Interfaces[0].CaptureID = "replacement"
	opts.Snapshotter.(*fakeSnapshotter).set(snap)
	third := next("Wi-Fi")
	if !second.closed.Load() {
		t.Fatal("old handle retained after replacement")
	}
	now := time.Now()
	watch.EmitJump(watch.Jump{Kind: watch.JumpSuspend, From: now.Add(-time.Second), To: now, Duration: time.Second}, r.d.emit)
	fourth := next("Wi-Fi")
	if !third.closed.Load() {
		t.Fatal("old handle retained after resume")
	}
	if err := r.stop(t); err != nil || !fourth.closed.Load() {
		t.Fatalf("shutdown: %v", err)
	}
}

func TestCapturePinnedAdapterDisconnectionKeepsProbesRunning(t *testing.T) {
	opts := fastOptions(t)
	opts.Capture = CaptureConfig{Enabled: true, Interface: "eth0"}
	host := platform.Native()
	host.Capabilities.Capture = "test"
	opts.Host = &host
	host.OpenCapture = func(name string, _ bool) (platform.FrameSource, error) {
		if name != "eth0" {
			return nil, errors.New("wrong adapter")
		}
		return &reconnectSource{iface: name}, nil
	}
	r := startDaemon(t, opts)
	waitFor(t, 3*time.Second, "capture startup", func() bool { return r.d.capture.status().Running })
	snap := baseSnap()
	snap.Interfaces[0].Up = false
	snap.Interfaces = append(snap.Interfaces, watch.Iface{Name: "other", Up: true, Carrier: true})
	snap.DefaultRoute.Iface = "other"
	opts.Snapshotter.(*fakeSnapshotter).set(snap)
	waitFor(t, 3*time.Second, "pinned adapter loss with working probes", func() bool {
		status := r.d.Status(context.Background())
		return !status.Capture.Running && strings.Contains(status.Capture.LastError, "eth0") && status.Probes["internet"].OK > 0
	})
	opts.Snapshotter.(*fakeSnapshotter).set(baseSnap())
	waitFor(t, 3*time.Second, "pinned adapter return", func() bool {
		status := r.d.capture.status()
		return status.Running && status.Interface == "eth0" && status.LastError == ""
	})
}

// fakeCaptureSource hands frames to the daemon, one after the other.
type fakeCaptureSource struct {
	frames chan []byte
	closed chan struct{}
	once   sync.Once
}

func newFakeCaptureSource() *fakeCaptureSource {
	return &fakeCaptureSource{
		frames: make(chan []byte, 1024),
		closed: make(chan struct{}),
	}
}

func (s *fakeCaptureSource) Read() ([]byte, time.Time, error) {
	select {
	case f := <-s.frames:
		return f, time.Now(), nil
	case <-s.closed:
		return nil, time.Time{}, os.ErrClosed
	}
}

func (s *fakeCaptureSource) Close() error {
	s.once.Do(func() { close(s.closed) })
	return nil
}

func (s *fakeCaptureSource) Iface() string { return "eth0" }

func (s *fakeCaptureSource) push(f []byte) {
	select {
	case s.frames <- f:
	default:
		// The test does not care about a full queue.
	}
}

// arpFrame builds a small ARP frame.
func arpFrame() []byte {
	b := make([]byte, 14+28)
	copy(b[0:6], []byte{0xff, 0xff, 0xff, 0xff, 0xff, 0xff})
	copy(b[6:12], []byte{0xaa, 0xbb, 0xcc, 0xdd, 0xee, 0xff})
	b[12], b[13] = 0x08, 0x06
	b[14], b[15] = 0x00, 0x01
	b[16], b[17] = 0x08, 0x00
	b[18], b[19] = 0x06, 0x04
	b[20], b[21] = 0x00, 0x01
	copy(b[22:28], []byte{0xaa, 0xbb, 0xcc, 0xdd, 0xee, 0xff})
	copy(b[28:32], []byte{192, 168, 1, 42})
	return b
}

func TestDiskCaptureUsesFilteredFramesAndRecoversEvictedPackets(t *testing.T) {
	opts := fastOptions(t)
	opts.Capture = CaptureConfig{Enabled: true, RingAge: 500 * time.Millisecond, DiskBytes: 1 << 20, SegmentBytes: 64 << 10}
	d, err := New(opts)
	if err != nil {
		t.Fatal(err)
	}
	defer d.Close()
	now := time.Now().Add(-time.Second)
	d.captureFrame(arpFrame(), now, "eth0")
	d.captureFrame([]byte{1, 2, 3}, now, "eth0")
	d.captureFrame(arpFrame(), now.Add(time.Second), "eth0")
	if d.capture.ring.Len() != 1 {
		t.Fatal("expected the first packet to be evicted from RAM")
	}
	inc := store.Incident{ID: "test", Phase: store.IncidentRecovered, StartedAt: now, EndedAt: now.Add(time.Second)}
	d.captureIncident(context.Background(), inc)
	st := d.capture.status()
	if st.Disk == nil || st.Disk.Written != 2 || st.Files != 1 {
		t.Fatalf("capture status: %+v", st)
	}
	rows, err := d.st.EvidenceForIncident(context.Background(), inc.ID)
	if err != nil || len(rows) != 1 || rows[0].Packets != 2 {
		t.Fatalf("incident evidence: %+v, %v", rows, err)
	}
}

func TestDiskCaptureRecoversOpenIncidentAtRestart(t *testing.T) {
	opts := fastOptions(t)
	opts.Capture = CaptureConfig{Enabled: true, DiskBytes: 1 << 20, SegmentBytes: 64 << 10}
	ctx := context.Background()
	d, err := New(opts)
	if err != nil {
		t.Fatal(err)
	}
	now := time.Now()
	inc := store.Incident{ID: "interrupted", Phase: store.IncidentOpen, StartedAt: now,
		DropStartedAt: now, LastFailureAt: now, WindowFrom: now.Add(-time.Minute), WindowTo: now}
	if err := d.st.UpsertIncident(ctx, inc); err != nil {
		t.Fatal(err)
	}
	d.captureFrame(arpFrame(), now, "eth0")
	if err := d.Close(); err != nil {
		t.Fatal(err)
	}
	d, err = New(opts)
	if err != nil {
		t.Fatal(err)
	}
	defer d.Close()
	d.recordRestartGap(ctx, now.Add(time.Minute))
	got, ok, err := d.IncidentByID(ctx, inc.ID)
	if err != nil || !ok || got.Phase != store.IncidentUnknown || !got.CoverageGap {
		t.Fatalf("restart verdict: %+v, %v", got, err)
	}
	rows, err := d.st.EvidenceForIncident(ctx, inc.ID)
	if err != nil || len(rows) != 1 || rows[0].Packets != 1 {
		t.Fatalf("recovered evidence: %+v, %v", rows, err)
	}
}

func TestFollowUpWaitsForDeadlineAndCancelsOnFlap(t *testing.T) {
	opts := fastOptions(t)
	now := time.Now().UTC().Truncate(time.Millisecond)
	opts.Now = func() time.Time { return now }
	opts.Capture = CaptureConfig{Enabled: true, After: time.Minute}
	d, err := New(opts)
	if err != nil {
		t.Fatal(err)
	}
	defer d.Close()
	ctx := context.Background()
	inc := store.Incident{ID: "follow-up", Phase: store.IncidentRecovered, StartedAt: now.Add(-time.Second), ClosedAt: now, EndedAt: now}
	if err := d.st.UpsertIncident(ctx, inc); err != nil {
		t.Fatal(err)
	}
	d.captureFrame(arpFrame(), now, "eth0")
	d.scheduleCapture(inc)
	if !d.freezePending(false).Equal(now.Add(time.Minute)) || d.capture.status().Files != 0 {
		t.Fatal("froze before the follow-up deadline")
	}
	inc.Phase = store.IncidentOpen
	d.scheduleCapture(inc)
	if !d.freezePending(false).IsZero() {
		t.Fatal("a reopened incident still has a pending freeze")
	}
	inc.Phase = store.IncidentRecovered
	inc.ClosedAt = now.Add(30 * time.Second)
	if err := d.st.UpsertIncident(ctx, inc); err != nil {
		t.Fatal(err)
	}
	d.scheduleCapture(inc)
	now = inc.ClosedAt.Add(30 * time.Second)
	d.captureFrame(arpFrame(), now, "eth0")
	d.freezePending(false)
	if d.capture.status().Files != 0 {
		t.Fatal("reused the first deadline")
	}
	now = inc.ClosedAt.Add(time.Minute)
	d.freezePending(false)
	rows, err := d.st.EvidenceForIncident(ctx, inc.ID)
	if err != nil || len(rows) != 1 || rows[0].Packets != 2 || rows[0].Truncated || !rows[0].To.Equal(now) {
		t.Fatalf("follow-up evidence: %+v, %v", rows, err)
	}
}

// TestDaemonFreezesTheCaptureOfAnIncident checks the flight recorder end to
// end: frames go into the ring, an incident opens and closes, and the packets
// of the window end up in a pcapng file with an evidence row.
func TestDaemonFreezesTheCaptureOfAnIncident(t *testing.T) {
	opts := fastOptions(t)
	var broken atomic.Bool
	broken.Store(true)
	opts.TCPProbe = func(ctx context.Context, layer event.Layer, role, target string, timeout time.Duration) probe.Result {
		if broken.Load() {
			return failingTCP(ctx, layer, role, target, timeout)
		}
		return okTCP(ctx, layer, role, target, timeout)
	}
	opts.Detect = detect.Config{RecoverStable: 200 * time.Millisecond, MergeWindow: time.Minute}
	evidenceDir := filepath.Join(t.TempDir(), "evidence")
	opts.Capture = CaptureConfig{
		Enabled:     true,
		Interface:   "eth0",
		EvidenceDir: evidenceDir,
		RingBytes:   1 << 20,
		RingAge:     10 * time.Minute,
		Before:      time.Minute,
		After:       150 * time.Millisecond,
	}
	src := newFakeCaptureSource()
	opts.CaptureSource = src

	r := startDaemon(t, opts)
	d := r.d
	ctx := context.Background()

	// Keep the ring fed while the incident opens and closes.
	stop := make(chan struct{})
	defer close(stop)
	go func() {
		for {
			select {
			case <-stop:
				return
			default:
			}
			src.push(arpFrame())
			time.Sleep(20 * time.Millisecond)
		}
	}()

	var inc store.Incident
	waitFor(t, 15*time.Second, "an internet incident", func() bool {
		found, ok := findIncident(t, d, "internet")
		if ok {
			inc = found
		}
		return ok
	})

	// The probes recover; the incident closes and its capture is frozen.
	broken.Store(false)

	// The incident must be closed before the capture is frozen.
	waitFor(t, 20*time.Second, "the incident to close", func() bool {
		found, ok := findIncident(t, d, "internet")
		if ok {
			inc = found
		}
		return ok && inc.Phase != store.IncidentOpen
	})

	waitFor(t, 15*time.Second, "the evidence file", func() bool {
		rows, err := d.st.EvidenceForIncident(ctx, inc.ID)
		return err == nil && len(rows) > 0
	})

	rows, err := d.st.EvidenceForIncident(ctx, inc.ID)
	if err != nil {
		t.Fatalf("EvidenceForIncident: %v", err)
	}
	ev := rows[0]
	if ev.Kind != store.EvidenceCapture {
		t.Fatalf("evidence kind = %q", ev.Kind)
	}
	if ev.SHA256 == "" {
		t.Error("the evidence row has no hash")
	}
	if ev.Packets == 0 {
		t.Error("the evidence row counts no packets")
	}
	if _, err := os.Stat(ev.Path); err != nil {
		t.Fatalf("the evidence file is missing: %v", err)
	}
	// The file must be a pcapng that can be read back.
	f, err := os.Open(ev.Path)
	if err != nil {
		t.Fatalf("open evidence: %v", err)
	}
	defer f.Close()
	packets, err := capture.ReadPcapng(f)
	if err != nil {
		t.Fatalf("the evidence file is not a readable pcapng: %v", err)
	}
	if len(packets) == 0 {
		t.Fatal("the evidence file holds no packets")
	}
}

// TestCaptureStatusCountsWhatItKept checks that the capture counters are
// visible: a capture that silently drops packets is worse than no capture.
func TestCaptureStatusCountsWhatItKept(t *testing.T) {
	opts := fastOptions(t)
	opts.Capture = CaptureConfig{
		Enabled:     true,
		Interface:   "eth0",
		EvidenceDir: filepath.Join(t.TempDir(), "evidence"),
	}
	src := newFakeCaptureSource()
	opts.CaptureSource = src
	r := startDaemon(t, opts)
	d := r.d
	ctx := context.Background()

	src.push(arpFrame())
	src.push([]byte{1, 2, 3}) // too short to be a frame: filtered

	waitFor(t, 10*time.Second, "the capture counters", func() bool {
		st := d.Status(ctx)
		return st.Capture != nil && st.Capture.Ring.Seen >= 2
	})
	st := d.Status(ctx)
	if st.Capture == nil {
		t.Fatal("the status has no capture block")
	}
	if st.Capture.Ring.Kept == 0 {
		t.Error("the capture kept nothing")
	}
	if st.Capture.Ring.Filtered == 0 {
		t.Error("the malformed frame was not counted as filtered")
	}
	if !st.Capture.Enabled {
		t.Error("the status does not say that capture is on")
	}
}

// TestDaemonDoesNotCaptureWhenItIsOff makes sure the recorder stays quiet
// unless capture was asked for.
func TestDaemonDoesNotCaptureWhenItIsOff(t *testing.T) {
	opts := fastOptions(t)
	r := startDaemon(t, opts)
	st := r.d.Status(context.Background())
	if st.Capture != nil {
		t.Fatal("the status reports a capture that is not running")
	}
}

// TestCaptureProfileKeepsOnlyWhatItShould checks the profile inside the
// daemon: an ARP frame is kept, a plain UDP frame is dropped.
func TestCaptureProfileKeepsOnlyWhatItShould(t *testing.T) {
	opts := fastOptions(t)
	opts.Capture = CaptureConfig{Enabled: true, Interface: "eth0"}
	src := newFakeCaptureSource()
	opts.CaptureSource = src
	r := startDaemon(t, opts)
	d := r.d

	udp := make([]byte, 14+20+8+4)
	copy(udp[0:6], []byte{0x02, 0x11, 0x22, 0x33, 0x44, 0x55})
	copy(udp[6:12], []byte{0xaa, 0xbb, 0xcc, 0xdd, 0xee, 0xff})
	udp[12], udp[13] = 0x08, 0x00
	udp[14] = 0x45
	udp[23] = 17
	copy(udp[26:30], []byte{192, 168, 1, 42})
	copy(udp[30:34], []byte{192, 168, 1, 1})
	src.push(arpFrame())
	src.push(udp)

	waitFor(t, 10*time.Second, "the capture to see both frames", func() bool {
		st := d.Status(context.Background())
		return st.Capture != nil && st.Capture.Ring.Seen >= 2
	})
	st := d.Status(context.Background())
	if st.Capture.Ring.Kept != 1 {
		t.Fatalf("the ring kept %d frames, want 1 (the ARP frame)", st.Capture.Ring.Kept)
	}
	if st.Capture.Ring.Filtered != 1 {
		t.Fatalf("the ring filtered %d frames, want 1 (the UDP frame)", st.Capture.Ring.Filtered)
	}
}

// TestIncidentEvidenceSurvivesTheBundle checks that the events of an
// incident can be read back from the database in the canonical order: the
// bundle is built from exactly these events.
func TestIncidentEvidenceSurvivesTheBundle(t *testing.T) {
	opts := fastOptions(t)
	opts.TCPProbe = failingTCP
	opts.Detect = detect.Config{RecoverStable: 200 * time.Millisecond}
	r := startDaemon(t, opts)
	d := r.d
	ctx := context.Background()

	waitFor(t, 15*time.Second, "an internet incident", func() bool {
		_, ok := findIncident(t, d, "internet")
		return ok
	})
	inc, _ := findIncident(t, d, "internet")
	events, err := d.st.IncidentEvidence(ctx, inc)
	if err != nil {
		t.Fatalf("IncidentEvidence: %v", err)
	}
	if len(events) == 0 {
		t.Fatal("the incident has no evidence")
	}
	for i := 1; i < len(events); i++ {
		if event.Less(events[i], events[i-1]) {
			t.Fatal("the evidence is not in the canonical order")
		}
	}
	if !strings.Contains(inc.ID, "internet") {
		t.Fatalf("the incident id looks wrong: %q", inc.ID)
	}
}
