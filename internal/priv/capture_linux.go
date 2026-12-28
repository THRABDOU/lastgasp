//go:build linux

package priv

import (
	"encoding/binary"
	"errors"
	"fmt"
	"net"
	"os"
	"sync/atomic"
	"time"

	"golang.org/x/net/bpf"
	"golang.org/x/sys/unix"
)

// ErrCaptureUnavailable means the process may not capture packets: it needs
// CAP_NET_RAW (or root) for a packet socket. The recorder keeps working
// without capture; it only loses the packets.
var ErrCaptureUnavailable = errors.New("priv: packet capture is not available to this process (CAP_NET_RAW or root required)")

// ErrNoPacket means a read timed out with no frame waiting. It is not a
// capture failure: the caller simply tries again.
var ErrNoPacket = errors.New("priv: no packet")

// The actual socket open checks the process's CAP_NET_RAW permission.
func CaptureAvailability() error { return nil }

// CaptureSocket reads raw Ethernet frames from one interface.
//
// It is deliberately the only privileged piece of the capture path: it opens
// one packet socket, reads frames and hands them over. Everything else — the
// profile, the ring, the pcapng writer, the bundle — is pure Go and runs
// unprivileged.
type CaptureSocket struct {
	fd       int
	iface    string
	promisc  bool
	closed   atomic.Bool
	buf      []byte
	oob      []byte
	filtered bool
}

// OpenCapture opens a packet socket on the interface.
//
// Promiscuous mode is off by default: the recorder sees the traffic of this
// machine, not the traffic of the whole network. Turning it on is a decision
// the user has to make explicitly.
func OpenCapture(iface string, promisc bool) (*CaptureSocket, error) {
	if iface == "" {
		return nil, errors.New("priv: capture needs an interface name")
	}
	ifi, err := net.InterfaceByName(iface)
	if err != nil {
		return nil, fmt.Errorf("priv: capture interface %s: %w", iface, err)
	}
	fd, err := unix.Socket(unix.AF_PACKET, unix.SOCK_RAW|unix.SOCK_CLOEXEC, int(htons(unix.ETH_P_ALL)))
	if err != nil {
		if errors.Is(err, unix.EPERM) || errors.Is(err, unix.EACCES) {
			return nil, ErrCaptureUnavailable
		}
		return nil, fmt.Errorf("priv: open packet socket: %w", err)
	}
	c := &CaptureSocket{
		fd:      fd,
		iface:   iface,
		promisc: promisc,
		buf:     make([]byte, 65536),
		oob:     make([]byte, 1024),
	}
	// A bigger receive buffer means fewer kernel drops under load.
	_ = unix.SetsockoptInt(fd, unix.SOL_SOCKET, unix.SO_RCVBUF, 4<<20)
	_ = unix.SetsockoptInt(fd, unix.SOL_SOCKET, unix.SO_TIMESTAMPNS, 1)
	// The read must never block forever: a daemon that is asked to stop
	// closes the socket, and on Linux a close does not wake a thread stuck
	// in receive on the same descriptor. A short receive timeout turns a
	// quiet interface into ErrNoPacket, which lets Read notice the close.
	_ = unix.SetsockoptTimeval(fd, unix.SOL_SOCKET, unix.SO_RCVTIMEO, &unix.Timeval{Usec: 200_000})

	addr := &unix.SockaddrLinklayer{
		Protocol: htons(unix.ETH_P_ALL),
		Ifindex:  ifi.Index,
	}
	if err := unix.Bind(fd, addr); err != nil {
		unix.Close(fd)
		return nil, fmt.Errorf("priv: bind packet socket to %s: %w", iface, err)
	}
	if promisc {
		mreq := &unix.PacketMreq{
			Ifindex: int32(ifi.Index),
			Type:    unix.PACKET_MR_PROMISC,
		}
		if err := unix.SetsockoptPacketMreq(fd, unix.SOL_PACKET, unix.PACKET_ADD_MEMBERSHIP, mreq); err != nil {
			unix.Close(fd)
			return nil, fmt.Errorf("priv: promiscuous mode on %s: %w", iface, err)
		}
	}
	// The kernel filter only removes frames the profile would drop anyway.
	// It is an optimisation, never the decision: the profile in user space
	// still decides what is kept.
	if err := attachEtherFilter(fd); err == nil {
		c.filtered = true
	}
	return c, nil
}

// attachEtherFilter keeps ARP, IPv4 and IPv6 and drops the rest. It is
// deliberately conservative: a bug here must never hide a packet the profile
// would have kept.
func attachEtherFilter(fd int) error {
	prog, err := bpf.Assemble([]bpf.Instruction{
		bpf.LoadAbsolute{Off: 12, Size: 2},
		bpf.JumpIf{Cond: bpf.JumpEqual, Val: 0x0800, SkipTrue: 3, SkipFalse: 0},
		bpf.JumpIf{Cond: bpf.JumpEqual, Val: 0x86DD, SkipTrue: 2, SkipFalse: 0},
		bpf.JumpIf{Cond: bpf.JumpEqual, Val: 0x0806, SkipTrue: 1, SkipFalse: 0},
		bpf.RetConstant{Val: 0},
		bpf.RetConstant{Val: 0xFFFF},
	})
	if err != nil {
		return err
	}
	filters := make([]unix.SockFilter, len(prog))
	for i, p := range prog {
		filters[i] = unix.SockFilter{Code: p.Op, Jt: p.Jt, Jf: p.Jf, K: p.K}
	}
	return unix.SetsockoptSockFprog(fd, unix.SOL_SOCKET, unix.SO_ATTACH_FILTER, &unix.SockFprog{
		Len:    uint16(len(filters)),
		Filter: &filters[0],
	})
}

// Iface returns the interface the socket reads from.
func (c *CaptureSocket) Iface() string { return c.iface }

// Promiscuous reports whether promiscuous mode was requested.
func (c *CaptureSocket) Promiscuous() bool { return c.promisc }

// Filtered reports whether the kernel-side filter is active.
func (c *CaptureSocket) Filtered() bool { return c.filtered }

// Read returns the next frame and the time it was captured.
//
// The returned slice is only valid until the next call.
func (c *CaptureSocket) Read() ([]byte, time.Time, error) {
	for {
		if c.closed.Load() {
			return nil, time.Time{}, os.ErrClosed
		}
		n, oobn, _, _, err := unix.Recvmsg(c.fd, c.buf, c.oob, 0)
		if err != nil {
			if errors.Is(err, unix.EINTR) {
				continue
			}
			if errors.Is(err, unix.EAGAIN) || errors.Is(err, unix.EWOULDBLOCK) {
				return nil, time.Time{}, ErrNoPacket
			}
			return nil, time.Time{}, fmt.Errorf("priv: read packet: %w", err)
		}
		at := c.timestamp(c.oob[:oobn])
		return c.buf[:n], at, nil
	}
}

// timestamp reads the kernel timestamp of the frame. When the kernel did not
// provide one, the read time is used.
func (c *CaptureSocket) timestamp(oob []byte) time.Time {
	msgs, err := unix.ParseSocketControlMessage(oob)
	if err != nil {
		return time.Now()
	}
	for _, m := range msgs {
		if m.Header.Level != unix.SOL_SOCKET || m.Header.Type != unix.SO_TIMESTAMPNS {
			continue
		}
		if len(m.Data) < 16 {
			continue
		}
		sec := int64(binary.NativeEndian.Uint64(m.Data[0:8]))
		nsec := int64(binary.NativeEndian.Uint64(m.Data[8:16]))
		return time.Unix(sec, nsec)
	}
	return time.Now()
}

// Close closes the socket.
func (c *CaptureSocket) Close() error {
	if c == nil || c.closed.Swap(true) {
		return nil
	}
	return unix.Close(c.fd)
}

// htons converts a short from host to network byte order.
func htons(v uint16) uint16 {
	return v<<8 | v>>8
}
