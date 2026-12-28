package priv

import (
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
	"unsafe"

	"github.com/lanpus/lastgasp/internal/watch"
)

func TestNpcapLibraryErrors(t *testing.T) {
	missing := filepath.Join(t.TempDir(), "wpcap.dll")
	if _, err := openNpcapLibrary(missing); !errors.Is(err, ErrCaptureUnavailable) {
		t.Fatalf("missing DLL: %v", err)
	}
	if err := os.WriteFile(missing, []byte("incompatible"), 0600); err != nil {
		t.Fatal(err)
	}
	if _, err := openNpcapLibrary(missing); !errors.Is(err, ErrCaptureUnavailable) {
		t.Fatalf("invalid DLL: %v", err)
	}
	if err := openError("Wi-Fi", "Access denied"); !strings.Contains(err.Error(), "permissions") || !strings.Contains(err.Error(), "Access denied") {
		t.Fatal(err)
	}
}

func TestNpcapAdapterMapping(t *testing.T) {
	const id = "{01234567-89AB-CDEF-0123-456789ABCDEF}"
	adapter := watch.Iface{Name: "Wi-Fi", CaptureID: id, Up: true}
	snap := watch.Snapshot{Interfaces: []watch.Iface{adapter}}
	device, err := npcapDevice(snap, "Wi-Fi")
	if err != nil || !strings.EqualFold(device, `\Device\NPF_`+id) {
		t.Fatalf("device %q: %v", device, err)
	}
	if _, err := npcapDevice(snap, "Ethernet"); err == nil {
		t.Fatal("unexpected fallback to another device")
	}
	for _, bad := range []watch.Iface{
		{Name: "Wi-Fi", CaptureID: id},
		{Name: "Wi-Fi", CaptureID: id, Up: true, Loopback: true},
		{Name: "Wi-Fi", CaptureID: "invalid", Up: true},
	} {
		if _, err := npcapDevice(watch.Snapshot{Interfaces: []watch.Iface{bad}}, bad.Name); err == nil {
			t.Fatalf("accepted invalid adapter %+v", bad)
		}
	}
	snap.Interfaces = append(snap.Interfaces, adapter)
	if _, err := npcapDevice(snap, "Wi-Fi"); err == nil {
		t.Fatal("accepted ambiguous adapter")
	}
}

func TestNpcapHeaderAndClose(t *testing.T) {
	if unsafe.Sizeof(pcapHeader{}) != 16 {
		t.Fatal("unexpected Windows pcap header layout")
	}
	header := pcapHeader{seconds: 1700000000, micros: 123456, captured: 14, original: 14}
	var raw [14]byte
	raw[0] = 1
	data, at, err := decodePacket(&header, &raw[0])
	raw[0] = 2
	if err != nil || !at.Equal(time.Unix(1700000000, 123456000)) || data[0] != 1 {
		t.Fatalf("timestamp or buffer lifetime: %v %v", at, err)
	}
	for _, bad := range []*pcapHeader{nil, {}, {captured: 14, original: 64}, {captured: 65536, original: 65536}, {captured: 14, original: 14, micros: 1000000}} {
		if _, _, err := decodePacket(bad, &raw[0]); err == nil {
			t.Fatal("accepted invalid header")
		}
	}
	s := &CaptureSocket{}
	if err := s.Close(); err != nil {
		t.Fatal(err)
	}
	if _, _, err := s.Read(); !errors.Is(err, os.ErrClosed) {
		t.Fatal(err)
	}
}
