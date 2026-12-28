//go:build !linux && !windows

package priv

import (
	"errors"
	"time"
)

// ErrCaptureUnavailable means this platform cannot capture packets. The
// recorder keeps working; it only loses the packets.
var ErrCaptureUnavailable = errors.New("priv: packet capture is not supported on this platform")

// ErrNoPacket means a read timed out with no frame waiting. It is never
// returned on this platform, where capture is unavailable.
var ErrNoPacket = errors.New("priv: no packet")

func CaptureAvailability() error { return ErrCaptureUnavailable }

// CaptureSocket is the non-Linux placeholder. Capture is a Linux feature in
// Phase 4; the rest of the tool works everywhere.
type CaptureSocket struct {
	iface string
}

// OpenCapture always fails on this platform.
func OpenCapture(iface string, promisc bool) (*CaptureSocket, error) {
	return nil, ErrCaptureUnavailable
}

// Iface returns the interface name.
func (c *CaptureSocket) Iface() string { return c.iface }

// Promiscuous reports whether promiscuous mode was requested.
func (c *CaptureSocket) Promiscuous() bool { return false }

// Filtered reports whether the kernel-side filter is active.
func (c *CaptureSocket) Filtered() bool { return false }

// Read always fails on this platform.
func (c *CaptureSocket) Read() ([]byte, time.Time, error) {
	return nil, time.Time{}, ErrCaptureUnavailable
}

// Close does nothing on this platform.
func (c *CaptureSocket) Close() error { return nil }
