package priv

import (
	"context"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"time"
	"unsafe"

	"github.com/lanpus/lastgasp/internal/watch"
	"golang.org/x/sys/windows"
)

var (
	ErrCaptureUnavailable = errors.New("Npcap unavailable. Install compatible Npcap separately from https://npcap.com/ and restart the recorder")
	ErrNoPacket           = errors.New("priv: no packet")
)

const (
	snapLength    = 65535
	pcapEthernet  = 1
	pcapErrorSize = 256
)

// Npcap's Windows timeval uses two 32-bit longs even on amd64. The default
// pcap_open_live timestamp precision is microseconds.
type pcapHeader struct {
	seconds, micros    int32
	captured, original uint32
}

type npcap struct {
	dll                                                     *windows.DLL
	open, nonblock, datalink, next, stats, lastError, close *windows.Proc
}

func loadNpcap() (*npcap, error) {
	sys, err := windows.GetSystemDirectory()
	if err != nil {
		return nil, err
	}
	// Never search the working directory, PATH or a user-provided directory.
	// Prefer the dedicated install, then check the WinPcap-compatible location.
	path := filepath.Join(sys, "Npcap", "wpcap.dll")
	if _, err := os.Stat(path); errors.Is(err, os.ErrNotExist) {
		path = filepath.Join(sys, "wpcap.dll")
	}
	return openNpcapLibrary(path)
}

func openNpcapLibrary(path string) (*npcap, error) {
	handle, err := windows.LoadLibraryEx(path, 0, windows.LOAD_LIBRARY_SEARCH_DLL_LOAD_DIR|windows.LOAD_LIBRARY_SEARCH_SYSTEM32)
	if err != nil {
		return nil, fmt.Errorf("%w (%v)", ErrCaptureUnavailable, err)
	}
	dll := &windows.DLL{Name: path, Handle: handle}
	api := &npcap{dll: dll}
	var version *windows.Proc
	for _, fn := range []struct {
		name string
		proc **windows.Proc
	}{
		{"pcap_lib_version", &version}, {"pcap_open_live", &api.open},
		{"pcap_setnonblock", &api.nonblock}, {"pcap_datalink", &api.datalink},
		{"pcap_next_ex", &api.next}, {"pcap_stats", &api.stats},
		{"pcap_geterr", &api.lastError}, {"pcap_close", &api.close},
	} {
		*fn.proc, err = dll.FindProc(fn.name)
		if err != nil {
			dll.Release()
			return nil, fmt.Errorf("%w (missing %s)", ErrCaptureUnavailable, fn.name)
		}
	}
	const prefix = "Npcap version "
	if pcapString(version, len(prefix)) != prefix {
		dll.Release()
		return nil, fmt.Errorf("%w (incompatible capture library)", ErrCaptureUnavailable)
	}
	return api, nil
}

// Copy the DLL-owned string while its handle is valid. Bound the copy and
// keep the native address out of Go's garbage-collected pointer space.
func pcapString(proc *windows.Proc, limit int, args ...uintptr) string {
	ptr, _, _ := proc.Call(args...)
	var buf [pcapErrorSize]byte
	var n uintptr
	if ptr == 0 || windows.ReadProcessMemory(windows.CurrentProcess(), ptr, &buf[0], uintptr(limit), &n) != nil {
		return ""
	}
	return windows.ByteSliceToString(buf[:n])
}

func CaptureAvailability() error {
	api, err := loadNpcap()
	if err != nil {
		return err
	}
	return api.dll.Release()
}

func npcapDevice(snap watch.Snapshot, name string) (string, error) {
	var selected *watch.Iface
	for i := range snap.Interfaces {
		adapter := &snap.Interfaces[i]
		if !strings.EqualFold(name, adapter.Name) {
			continue
		}
		if selected != nil {
			return "", fmt.Errorf("Npcap: ambiguous adapter name %q", name)
		}
		selected = adapter
	}
	if selected == nil || !selected.Up {
		return "", fmt.Errorf("Npcap: adapter %q is unavailable or disconnected", name)
	}
	if selected.Loopback {
		return "", errors.New("Npcap: select an Ethernet or Wi-Fi adapter instead of loopback")
	}
	guid, err := windows.GUIDFromString(selected.CaptureID)
	if err != nil {
		return "", fmt.Errorf("Npcap: adapter %q has no usable GUID", name)
	}
	return `\Device\NPF_` + guid.String(), nil
}

type CaptureSocket struct {
	mu        sync.Mutex
	api       *npcap
	handle    uintptr
	iface     string
	promisc   bool
	nextStats time.Time
	drops     uint64
	lastDrops uint32
}

func OpenCapture(iface string, promisc bool) (*CaptureSocket, error) {
	if iface == "" {
		return nil, errors.New("Npcap: select a network adapter")
	}
	api, err := loadNpcap()
	if err != nil {
		return nil, err
	}
	s := &CaptureSocket{api: api, iface: iface, promisc: promisc}
	if err := s.open(); err != nil {
		s.Close()
		return nil, err
	}
	return s, nil
}

func (s *CaptureSocket) open() error {
	snap, err := watch.SnapshotNow(context.Background())
	if err != nil {
		return fmt.Errorf("Npcap: list adapters: %w", err)
	}
	device, err := npcapDevice(snap, s.iface)
	if err != nil {
		return err
	}
	name, err := windows.BytePtrFromString(device)
	if err != nil {
		return err
	}
	var message [pcapErrorSize]byte
	var mode uintptr
	if s.promisc {
		mode = 1
	}
	s.handle, _, _ = s.api.open.Call(uintptr(unsafe.Pointer(name)), snapLength, mode, 200, uintptr(unsafe.Pointer(&message[0])))
	if s.handle == 0 {
		return openError(s.iface, windows.ByteSliceToString(message[:]))
	}
	link, _, _ := s.api.datalink.Call(s.handle)
	if int32(link) != pcapEthernet {
		return fmt.Errorf("Npcap: %q uses link type %d. Select an Ethernet-compatible adapter", s.iface, int32(link))
	}
	// Nonblocking reads let service shutdown and adapter changes interrupt
	// an idle interface without closing a handle inside a native call.
	result, _, _ := s.api.nonblock.Call(s.handle, 1, uintptr(unsafe.Pointer(&message[0])))
	if int32(result) != 0 {
		return fmt.Errorf("Npcap: enable nonblocking reads: %s", windows.ByteSliceToString(message[:]))
	}
	return nil
}

func openError(iface, detail string) error {
	return fmt.Errorf("Npcap: cannot open %q. Check the npcap driver and capture permissions for this account: %s", iface, detail)
}

func (s *CaptureSocket) Iface() string     { return s.iface }
func (s *CaptureSocket) Promiscuous() bool { return s.promisc }
func (s *CaptureSocket) Filtered() bool    { return false }

func (s *CaptureSocket) Read() ([]byte, time.Time, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.handle == 0 {
		return nil, time.Time{}, os.ErrClosed
	}
	if time.Now().After(s.nextStats) {
		var stats [6]uint32
		rc, _, _ := s.api.stats.Call(s.handle, uintptr(unsafe.Pointer(&stats[0])))
		if int32(rc) == 0 {
			s.drops += uint64(stats[1] - s.lastDrops)
			s.lastDrops = stats[1]
		}
		s.nextStats = time.Now().Add(time.Second)
	}
	var header *pcapHeader
	var data *byte
	rc, _, _ := s.api.next.Call(s.handle, uintptr(unsafe.Pointer(&header)), uintptr(unsafe.Pointer(&data)))
	switch int32(rc) {
	case 0:
		time.Sleep(25 * time.Millisecond)
		return nil, time.Time{}, ErrNoPacket
	case 1:
		return decodePacket(header, data)
	case -2:
		return nil, time.Time{}, errors.New("Npcap: capture ended")
	default:
		return nil, time.Time{}, fmt.Errorf("Npcap: read %q: %s", s.iface, pcapString(s.api.lastError, pcapErrorSize, s.handle))
	}
}

func decodePacket(header *pcapHeader, data *byte) ([]byte, time.Time, error) {
	if header == nil || data == nil || header.captured == 0 || header.captured > snapLength ||
		header.captured != header.original || header.micros < 0 || header.micros >= 1000000 {
		return nil, time.Time{}, errors.New("Npcap: invalid or truncated packet")
	}
	at := time.Unix(int64(header.seconds), int64(header.micros)*1000)
	// pcap_next_ex owns the buffer until the next read or close.
	return append([]byte(nil), unsafe.Slice(data, header.captured)...), at, nil
}

func (s *CaptureSocket) KernelDrops() uint64 {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.drops
}

func (s *CaptureSocket) Close() error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.handle != 0 {
		s.api.close.Call(s.handle)
		s.handle = 0
	}
	if s.api != nil {
		err := s.api.dll.Release()
		s.api = nil
		return err
	}
	return nil
}
