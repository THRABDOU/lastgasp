package capture

import (
	"bytes"
	"context"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func testDiskConfig(t *testing.T) DiskConfig {
	t.Helper()
	return DiskConfig{Dir: filepath.Join(t.TempDir(), "rolling"), MaxBytes: 2 * MinSegmentBytes, SegmentBytes: MinSegmentBytes}
}

func TestDiskRotationAndReopen(t *testing.T) {
	cfg := testDiskConfig(t)
	start := time.Unix(1700000000, 0).UTC()
	d, err := OpenDisk(cfg)
	if err != nil {
		t.Fatal(err)
	}
	if other, err := OpenDisk(cfg); err == nil {
		other.Close()
		t.Fatal("second writer opened the live directory")
	}
	for i := range 5 {
		p := Packet{At: start.Add(time.Duration(i) * time.Second), Data: bytes.Repeat([]byte{byte(i)}, 40000), OrigLen: 40010, Iface: "eth0"}
		if !d.Enqueue(p) {
			t.Fatal("queue rejected packet")
		}
	}
	if err := d.Close(); err != nil {
		t.Fatal(err)
	}
	st := d.Status()
	if st.Segments != 2 || st.Evicted != 3 || st.Written != 5 || st.Bytes > cfg.MaxBytes || st.Dropped != 0 {
		t.Fatalf("rotation: %+v", st)
	}
	d, err = OpenDisk(cfg)
	if err != nil {
		t.Fatal(err)
	}
	defer d.Close()
	if d.Status().Bytes != st.Bytes || len(d.segments) != 2 {
		t.Fatalf("reopened: %+v", d.Status())
	}
	for i, segment := range d.segments {
		if segment.iface != "eth0" || segment.profile != "minimal" || segment.bytes > cfg.SegmentBytes {
			t.Fatalf("metadata: %+v", segment)
		}
		data, err := os.ReadFile(segment.path)
		if err != nil {
			t.Fatal(err)
		}
		pkts, err := ReadPcapng(bytes.NewReader(data))
		if err != nil || len(pkts) != 1 || pkts[0].Data[0] != byte(i+3) || pkts[0].OrigLen != 40010 {
			t.Fatalf("read segment: %d packets, %v", len(pkts), err)
		}
	}
}

func TestDiskWindowAfterRestart(t *testing.T) {
	cfg := testDiskConfig(t)
	d, err := OpenDisk(cfg)
	if err != nil {
		t.Fatal(err)
	}
	now := time.Unix(1700000000, 0)
	for i := range 20 {
		d.Enqueue(Packet{At: now.Add(time.Duration(i) * time.Second), Data: bytes.Repeat([]byte{byte(i)}, 100), Iface: "eth0"})
	}
	if err := d.Close(); err != nil {
		t.Fatal(err)
	}
	d, err = OpenDisk(cfg)
	if err != nil {
		t.Fatal(err)
	}
	defer d.Close()
	f, err := d.Freeze(context.Background(), now, now.Add(19*time.Second), FreezeConfig{MaxBytes: 1000})
	if err != nil || !f.Capped || f.Bytes != 1000 || f.CutPackets != 10 || f.Packets[0].Data[0] != 0 || f.Packets[len(f.Packets)-1].Data[0] != 19 {
		t.Fatalf("frozen history: %+v, %v", f, err)
	}
}

func TestDiskRecoversCompleteBlocks(t *testing.T) {
	cfg := testDiskConfig(t)
	if err := os.MkdirAll(cfg.Dir, 0700); err != nil {
		t.Fatal(err)
	}
	var buf bytes.Buffer
	p := Packet{At: time.Now(), Data: make([]byte, 120)}
	if err := WritePcapng(&buf, []Packet{p, p}, PcapngOptions{Interface: "eth0", Filter: "minimal profile"}); err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(cfg.Dir, "lg-crashed.part")
	if err := os.WriteFile(path, buf.Bytes()[:buf.Len()-7], 0600); err != nil {
		t.Fatal(err)
	}
	for range 2 {
		d, err := OpenDisk(cfg)
		if err != nil {
			t.Fatal(err)
		}
		if err := d.Close(); err != nil {
			t.Fatal(err)
		}
		if d.Status().Recovered != 1 || len(d.segments) != 1 || d.segments[0].packets != 1 ||
			!strings.HasSuffix(d.segments[0].path, ".recovered.pcapng") {
			t.Fatalf("recovery: %+v %+v", d.Status(), d.segments)
		}
		data, err := os.ReadFile(d.segments[0].path)
		if err != nil {
			t.Fatal(err)
		}
		if packets, err := ReadPcapng(bytes.NewReader(data)); err != nil || len(packets) != 1 {
			t.Fatalf("recovered packets: %d, %v", len(packets), err)
		}
	}
}

func TestDiskBackpressureAndProtection(t *testing.T) {
	cfg := testDiskConfig(t)
	cfg.MaxBytes = MinSegmentBytes
	started := make(chan struct{})
	resume := make(chan struct{})
	cfg.CheckSpace = func(string, int64) error {
		select {
		case <-started:
		default:
			close(started)
			<-resume
		}
		return nil
	}
	cfg.Protected = func(time.Time, time.Time) (bool, error) { return true, nil }
	d, err := OpenDisk(cfg)
	if err != nil {
		t.Fatal(err)
	}
	p := Packet{At: time.Now(), Data: make([]byte, 40000)}
	d.Enqueue(p)
	<-started
	for range queuePackets {
		d.Enqueue(p)
	}
	st := d.Status()
	close(resume)
	if err := d.Close(); err != nil {
		t.Fatal(err)
	}
	if st.QueuedBytes > queueBytes || st.Dropped == 0 {
		t.Fatalf("unbounded queue: %+v", st)
	}
	st = d.Status()
	if st.Segments != 1 || st.Written != 1 || st.Evicted != 0 || !strings.Contains(st.LastError, "protected") {
		t.Fatalf("protected segment: %+v", st)
	}
}

func TestDiskFailureReported(t *testing.T) {
	cfg := testDiskConfig(t)
	cfg.CheckSpace = func(string, int64) error { return errors.New("disk full") }
	d, err := OpenDisk(cfg)
	if err != nil {
		t.Fatal(err)
	}
	d.Enqueue(Packet{At: time.Now(), Data: []byte{1}})
	if err := d.Close(); err != nil {
		t.Fatal(err)
	}
	if st := d.Status(); st.Dropped != 1 || st.Bytes != 0 || st.LastError != "disk full" {
		t.Fatalf("disk failure: %+v", st)
	}
}
