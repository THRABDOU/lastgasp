package capture

import (
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"runtime"
	"sort"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/google/gopacket/pcapgo"
)

const (
	MinSegmentBytes = 64 << 10
	MaxSegmentBytes = 64 << 20
	queuePackets    = 1024
	queueBytes      = 4 << 20
)

// DiskConfig describes a separate, opt-in rolling packet store. The caller
// supplies the filesystem reserve and incident protection checks.
type DiskConfig struct {
	Dir                    string
	MaxBytes, SegmentBytes int64
	Profile                Profile
	FlushInterval          time.Duration
	CheckSpace             func(string, int64) error
	Protected              func(from, to time.Time) (bool, error)
}

type DiskStatus struct {
	Bytes       int64     `json:"bytes"`
	MaxBytes    int64     `json:"max_bytes"`
	Segments    int       `json:"segments"`
	QueuedBytes int64     `json:"queued_bytes"`
	Written     uint64    `json:"written"`
	Dropped     uint64    `json:"dropped"`
	Evicted     uint64    `json:"evicted"`
	Recovered   int       `json:"recovered"`
	LastSync    time.Time `json:"last_sync,omitzero"`
	LastError   string    `json:"last_error,omitempty"`
}

type diskSegment struct {
	path, iface, profile string
	from, to             time.Time
	bytes                int64
	packets              int
}

type diskRequest struct {
	packet Packet
	seal   chan error
}

// DiskWriter owns its files on a single worker. Enqueue never waits for I/O.
// Packet data must remain immutable, as it does in the in-memory ring.
type DiskWriter struct {
	cfg     DiskConfig
	queue   chan diskRequest
	done    chan struct{}
	gate    sync.RWMutex
	closed  bool
	queued  atomic.Int64
	dropped atomic.Uint64
	mu      sync.Mutex
	status  DiskStatus
	// The worker mutates the index under mu. Readers take a snapshot.
	segments []diskSegment
	active   diskSegment
	file     *os.File
	writer   *pcapgo.NgWriter
	dirty    bool
	closeErr error
	lock     *os.File
}

func OpenDisk(cfg DiskConfig) (*DiskWriter, error) {
	if cfg.Dir == "" || cfg.SegmentBytes < MinSegmentBytes || cfg.SegmentBytes > MaxSegmentBytes || cfg.SegmentBytes > cfg.MaxBytes {
		return nil, errors.New("capture: disk segments must be 64 KiB to 64 MiB and fit the disk budget")
	}
	if cfg.FlushInterval <= 0 {
		cfg.FlushInterval = 5 * time.Second
	}
	if err := os.MkdirAll(cfg.Dir, 0700); err != nil {
		return nil, err
	}
	info, err := os.Lstat(cfg.Dir)
	if err != nil {
		return nil, err
	}
	if !info.IsDir() || (runtime.GOOS != "windows" && info.Mode().Perm()&0077 != 0) {
		return nil, errors.New("capture: rolling directory must be private and must not be a symlink")
	}
	lock, err := os.OpenFile(filepath.Join(cfg.Dir, ".writer.lock"), os.O_CREATE|os.O_RDWR, 0600)
	if err != nil {
		return nil, err
	}
	if err := lockDirectory(lock); err != nil {
		lock.Close()
		return nil, fmt.Errorf("capture: lock rolling directory: %w", err)
	}
	d := &DiskWriter{
		lock: lock,
		cfg:  cfg, queue: make(chan diskRequest, queuePackets), done: make(chan struct{}),
		status: DiskStatus{MaxBytes: cfg.MaxBytes},
	}
	if err := d.recoverSegments(); err != nil {
		lock.Close()
		return nil, err
	}
	go d.run()
	return d, nil
}

func (d *DiskWriter) Status() DiskStatus {
	d.mu.Lock()
	defer d.mu.Unlock()
	st := d.status
	st.QueuedBytes = d.queued.Load()
	st.Dropped = d.dropped.Load()
	return st
}

func (d *DiskWriter) Enqueue(p Packet) bool {
	d.gate.RLock()
	defer d.gate.RUnlock()
	if d.closed || len(p.Data) == 0 || len(p.Data) > 65535 || len(p.Iface) > 255 {
		d.dropped.Add(1)
		return false
	}
	n := int64(len(p.Data))
	if d.queued.Add(n) <= queueBytes {
		select {
		case d.queue <- diskRequest{packet: p}:
			return true
		default:
		}
	}
	d.queued.Add(-n)
	d.dropped.Add(1)
	return false
}

// Seal ensures that earlier packets are visible as complete segments.
func (d *DiskWriter) Seal() error {
	d.gate.RLock()
	defer d.gate.RUnlock()
	if d.closed {
		return errors.New("capture: disk writer is closed")
	}
	done := make(chan error, 1)
	d.queue <- diskRequest{seal: done}
	return <-done
}

func (d *DiskWriter) Close() error {
	d.gate.Lock()
	if !d.closed {
		d.closed = true
		close(d.queue)
	}
	d.gate.Unlock()
	<-d.done
	return d.closeErr
}

func (d *DiskWriter) run() {
	defer close(d.done)
	ticker := time.NewTicker(d.cfg.FlushInterval)
	defer ticker.Stop()
	var retryAfter time.Time
	for {
		select {
		case req, ok := <-d.queue:
			if !ok {
				d.closeErr = errors.Join(d.finish(), d.lock.Close())
				return
			}
			if req.seal != nil {
				req.seal <- d.finish()
				continue
			}
			if time.Now().Before(retryAfter) {
				d.queued.Add(-int64(len(req.packet.Data)))
				d.dropped.Add(1)
				continue
			}
			err := d.write(req.packet)
			d.queued.Add(-int64(len(req.packet.Data)))
			if err != nil {
				d.dropped.Add(1)
				d.fail(err)
				retryAfter = time.Now().Add(time.Second)
			}
		case <-ticker.C:
			if err := d.sync(); err != nil {
				d.fail(err)
			}
		}
	}
}

func (d *DiskWriter) fail(err error) {
	d.mu.Lock()
	d.status.LastError = err.Error()
	d.mu.Unlock()
	if d.file != nil {
		// Leave the partial file in place for recovery. Never append to a
		// writer after a short write or a failed sync.
		d.file.Close()
		if d.active.path != d.file.Name() {
			// A header write failed before the first packet was accepted.
			_ = os.Remove(d.file.Name())
		}
		d.file, d.writer = nil, nil
		d.dirty = false
	}
}

func (d *DiskWriter) write(p Packet) error {
	// Enhanced Packet Blocks include 32 bytes of framing and 4-byte padding.
	size := int64(32 + (len(p.Data)+3)&^3)
	if d.file != nil && (p.Iface != d.active.iface || d.active.bytes+size > d.cfg.SegmentBytes) {
		if err := d.finish(); err != nil {
			return err
		}
	}
	if d.file == nil {
		if err := d.start(p.Iface); err != nil {
			return err
		}
	}
	if d.active.bytes+size > d.cfg.SegmentBytes {
		return errors.New("capture: frame larger than disk segment")
	}
	if err := writePacket(d.writer, p, 0); err != nil {
		return err
	}
	d.active.bytes += size
	if d.active.packets == 0 || p.At.Before(d.active.from) {
		d.active.from = p.At
	}
	if d.active.packets == 0 || p.At.After(d.active.to) {
		d.active.to = p.At
	}
	d.active.packets++
	d.dirty = true
	d.mu.Lock()
	d.status.Written++
	d.status.Bytes += size
	d.mu.Unlock()
	return nil
}

func (d *DiskWriter) start(iface string) error {
	if d.cfg.CheckSpace != nil {
		if err := d.cfg.CheckSpace(d.cfg.Dir, d.cfg.SegmentBytes); err != nil {
			return err
		}
	}
	if err := d.makeRoom(d.cfg.SegmentBytes); err != nil {
		return err
	}
	f, err := os.CreateTemp(d.cfg.Dir, "lg-*.part")
	if err != nil {
		return err
	}
	d.file = f
	profile := d.cfg.Profile.String()
	d.writer, err = newPcapngWriter(f, PcapngOptions{Interface: iface, Filter: profile + " profile"})
	if err != nil {
		return err
	}
	if err := d.writer.Flush(); err != nil {
		return err
	}
	info, err := f.Stat()
	if err != nil {
		return err
	}
	if info.Size()+32 > d.cfg.SegmentBytes {
		return errors.New("capture: segment header exceeds the configured size")
	}
	d.active = diskSegment{path: f.Name(), iface: iface, profile: profile, bytes: info.Size()}
	d.mu.Lock()
	d.status.Bytes += info.Size()
	d.status.Segments++
	d.mu.Unlock()
	return syncDirectory(d.cfg.Dir)
}

func (d *DiskWriter) sync() error {
	if !d.dirty {
		return nil
	}
	if err := d.writer.Flush(); err != nil {
		return err
	}
	if err := d.file.Sync(); err != nil {
		return err
	}
	d.dirty = false
	d.mu.Lock()
	d.status.LastSync = time.Now().UTC()
	d.mu.Unlock()
	return nil
}

func (d *DiskWriter) finish() error {
	if d.file == nil {
		return nil
	}
	if err := d.sync(); err != nil {
		d.fail(err)
		return err
	}
	if err := d.file.Close(); err != nil {
		d.fail(err)
		return err
	}
	d.file, d.writer = nil, nil
	final := strings.TrimSuffix(d.active.path, ".part") + ".pcapng"
	if err := publishSegment(d.active.path, final); err != nil {
		d.fail(err)
		return err
	}
	d.active.path = final
	d.mu.Lock()
	d.segments = append(d.segments, d.active)
	d.mu.Unlock()
	d.active = diskSegment{}
	return syncDirectory(d.cfg.Dir)
}

func publishSegment(source, dest string) error {
	if _, err := os.Lstat(dest); err == nil {
		return errors.New("capture: refusing to replace an existing segment")
	} else if !errors.Is(err, os.ErrNotExist) {
		return err
	}
	return os.Rename(source, dest)
}

func (d *DiskWriter) makeRoom(need int64) error {
	for d.Status().Bytes > d.cfg.MaxBytes-need {
		index := -1
		for i, seg := range d.segments {
			if d.cfg.Protected != nil {
				protected, err := d.cfg.Protected(seg.from, seg.to)
				if err != nil {
					return err
				}
				if protected {
					continue
				}
			}
			index = i
			break
		}
		if index < 0 {
			return errors.New("capture: disk budget occupied by protected or incomplete segments")
		}
		seg := d.segments[index]
		if err := os.Remove(seg.path); err != nil {
			return err
		}
		d.mu.Lock()
		d.segments = append(d.segments[:index], d.segments[index+1:]...)
		d.status.Bytes -= seg.bytes
		d.status.Segments--
		d.status.Evicted++
		d.mu.Unlock()
	}
	return nil
}

func (d *DiskWriter) recoverSegments() error {
	entries, err := os.ReadDir(d.cfg.Dir)
	if err != nil {
		return err
	}
	for _, entry := range entries {
		name := entry.Name()
		if !strings.HasPrefix(name, "lg-") || !(strings.HasSuffix(name, ".pcapng") || strings.HasSuffix(name, ".part")) {
			continue
		}
		if !entry.Type().IsRegular() {
			return fmt.Errorf("capture: unexpected segment type %s", name)
		}
		seg, recovered, err := recoverSegment(filepath.Join(d.cfg.Dir, name))
		if err != nil {
			return err
		}
		if seg.packets == 0 {
			continue
		}
		d.segments = append(d.segments, seg)
		d.status.Bytes += seg.bytes
		d.status.Segments++
		if recovered {
			d.status.Recovered++
		}
	}
	sort.Slice(d.segments, func(i, j int) bool { return d.segments[i].from.Before(d.segments[j].from) })
	return d.makeRoom(0)
}

func syncDirectory(dir string) error {
	if runtime.GOOS == "windows" {
		return nil
	}
	f, err := os.Open(dir)
	if err != nil {
		return err
	}
	defer f.Close()
	return f.Sync()
}
