package bundle

import (
	"archive/zip"
	"bytes"
	"testing"
	"time"

	"github.com/lanpus/lastgasp/internal/capture"
)

func fuzzLimits() Limits {
	return Limits{MaxTotalBytes: 1 << 20, MaxFileBytes: 1 << 20, MaxRatio: 1000}
}

func FuzzRead(f *testing.F) {
	// A real bundle is the primary seed, so the fuzzer mutates a valid zip
	// rather than starting from noise.
	var valid bytes.Buffer
	b := &Bundle{
		Incident: testIncident(),
		Events:   testEvents(),
		Packets:  []capture.Packet{testPacket()},
	}
	if err := Write(&valid, b, Options{CreatedAt: time.Unix(1700000000, 0).UTC(), Tool: "fuzz", Redacted: false}); err != nil {
		f.Fatalf("seed bundle: %v", err)
	}
	f.Add(valid.Bytes())
	f.Add([]byte{})
	f.Add([]byte("PK\x03\x04 not really a zip"))
	// A valid zip that is not a LastGasp bundle.
	var other bytes.Buffer
	zw := zip.NewWriter(&other)
	w, _ := zw.Create("hello.txt")
	_, _ = w.Write([]byte("hello"))
	_ = zw.Close()
	f.Add(other.Bytes())

	f.Fuzz(func(t *testing.T, data []byte) {
		if len(data) > 1<<20 {
			t.Skip("bundle fuzz input too large")
		}
		got, err := Read(bytes.NewReader(data), int64(len(data)), fuzzLimits())
		if err != nil {
			return
		}
		if got == nil {
			t.Fatal("Read returned nil bundle without an error")
		}
		// Anything Read accepts must render a report and replay without
		// panicking: both walk the same untrusted fields.
		_, _ = ReportHTML(got, Options{Redacted: true})
		rep := NewReplay(got)
		_ = rep.Steps()
		if len(got.Events) > 0 {
			_ = rep.StatesAt(got.Events[0].At)
		}
		_ = rep.PacketsAround(time.Unix(1700000000, 0).UTC(), time.Minute)
	})
}
