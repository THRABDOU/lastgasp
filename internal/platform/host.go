// Package platform supplies host capabilities to foreground and service runs.
package platform

import (
	"context"
	"os"
	"path/filepath"
	"runtime"
	"time"

	"github.com/lanpus/lastgasp/internal/event"
	"github.com/lanpus/lastgasp/internal/priv"
	"github.com/lanpus/lastgasp/internal/probe"
	"github.com/lanpus/lastgasp/internal/watch"
)

type FrameSource interface {
	Read() ([]byte, time.Time, error)
	Close() error
	Iface() string
}

// Host isolates the OS-specific operations. Probes, diagnosis, the store and
// replay all consume the same event representation on every platform.
type Host struct {
	Snapshotter  watch.Snapshotter
	Watcher      watch.Watcher
	Lifecycle    func(context.Context, func(event.Event))
	OpenCapture  func(string, bool) (FrameSource, error)
	NewPinger    func() probe.Pinger
	Capabilities Capabilities
}

type Capabilities struct {
	OS             string `json:"os"`
	Architecture   string `json:"architecture"`
	NetworkEvents  string `json:"network_events"`
	Lifecycle      string `json:"lifecycle"`
	Capture        string `json:"capture"`
	Service        string `json:"service"`
	LocalTransport string `json:"local_transport"`
}

func Native() Host {
	h := Host{
		Snapshotter: watch.SnapshotterFunc(watch.SnapshotNow),
		Watcher:     watch.DefaultWatcher(),
		Lifecycle:   watch.WatchLifecycle,
		OpenCapture: func(iface string, promisc bool) (FrameSource, error) {
			return priv.OpenCapture(iface, promisc)
		},
		NewPinger: func() probe.Pinger { return priv.NewPinger() },
		Capabilities: Capabilities{
			OS: runtime.GOOS, Architecture: runtime.GOARCH, NetworkEvents: "polling",
			Lifecycle: "clock comparison", Capture: "unsupported", Service: "foreground",
			LocalTransport: "loopback",
		},
	}
	if runtime.GOOS == "linux" {
		h.Capabilities.NetworkEvents = "netlink"
		h.Capabilities.Lifecycle = "boottime"
		h.Capabilities.Capture = "AF_PACKET"
		h.Capabilities.Service = "systemd"
		h.Capabilities.LocalTransport = "unix socket"
	} else if runtime.GOOS == "windows" {
		h.Capabilities.LocalTransport = "named pipe"
		h.Capabilities.NetworkEvents = "IP Helper polling"
		h.Capabilities.Lifecycle = "Windows uptime"
		h.Capabilities.Service = "Windows Service"
		h.Capabilities.Capture = "Npcap"
	}
	return h
}

var ErrNoPacket = priv.ErrNoPacket

// CaptureAvailability checks for a compatible backend without opening a device.
func CaptureAvailability() error { return priv.CaptureAvailability() }

const LinuxDBPath = "/var/lib/lastgasp/lastgasp.db"
const LinuxUnitDir = "/etc/systemd/system"

func DatabasePath() string {
	if p := os.Getenv("LASTGASP_DB"); p != "" {
		return p
	}
	if runtime.GOOS == "linux" {
		return LinuxDBPath
	}
	if dir, err := os.UserCacheDir(); err == nil && dir != "" {
		return filepath.Join(dir, "lastgasp", "lastgasp.db")
	}
	return "lastgasp.db"
}

func ConfigPath() string {
	if runtime.GOOS == "windows" {
		base := os.Getenv("ProgramData")
		if base == "" {
			base = `C:\ProgramData`
		}
		return filepath.Join(base, "LastGasp", "config.toml")
	}
	return "/etc/lastgasp/config.toml"
}
