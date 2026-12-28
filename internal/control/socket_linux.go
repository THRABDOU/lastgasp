package control

import (
	"context"
	"errors"
	"net"
	"os"
	"path/filepath"
	"strconv"

	"golang.org/x/sys/unix"
)

const systemSocket = "/run/lastgasp-control.sock"

// DesktopEndpoint prefers the signed-in user's foreground recorder.
func DesktopEndpoint() string {
	path := DefaultEndpoint()
	if _, err := os.Lstat(path); errors.Is(err, os.ErrNotExist) {
		if info, err := os.Lstat(systemSocket); err == nil && info.Mode()&os.ModeSocket != 0 {
			return systemSocket
		}
	}
	return path
}

func DefaultEndpoint() string {
	dir := os.Getenv("XDG_RUNTIME_DIR")
	if dir == "" {
		dir, _ = os.UserCacheDir()
	}
	return filepath.Join(dir, "lastgasp", "control.sock")
}

func Listen(path string) (net.Listener, error) {
	if path == DefaultEndpoint() && os.Getenv("LISTEN_PID") == strconv.Itoa(os.Getpid()) {
		if os.Getenv("LISTEN_FDS") != "1" {
			return nil, errors.New("control: expected one systemd socket")
		}
		file := os.NewFile(3, "lastgasp-control")
		defer file.Close()
		ln, err := net.FileListener(file)
		if err != nil {
			return nil, err
		}
		if ln.Addr().Network() != "unix" || ln.Addr().String() != systemSocket {
			ln.Close()
			return nil, errors.New("control: unexpected systemd socket")
		}
		// systemd owns the socket and limits access to its configured group.
		return ln, nil
	}
	dir := filepath.Dir(path)
	if err := os.MkdirAll(dir, 0700); err != nil {
		return nil, err
	}
	info, err := os.Lstat(dir)
	if err != nil {
		return nil, err
	}
	if !info.IsDir() || info.Mode().Perm()&0077 != 0 {
		return nil, errors.New("control: expected a private socket directory")
	}
	l, err := net.Listen("unix", path)
	if err != nil {
		return nil, err
	}
	if err := os.Chmod(path, 0600); err != nil {
		l.Close()
		return nil, err
	}
	return peerListener{l}, nil
}

func ListenForOperator(path, operator string) (net.Listener, error) {
	if operator != "" {
		return nil, errors.New("control: use the systemd socket group on Linux")
	}
	return Listen(path)
}

type peerListener struct{ net.Listener }

func (l peerListener) Accept() (net.Conn, error) {
	for {
		conn, err := l.Listener.Accept()
		if err != nil {
			return nil, err
		}
		if sameUser(conn) {
			return conn, nil
		}
		conn.Close()
	}
}

func sameUser(conn net.Conn) bool {
	return peerUID(conn, uint32(os.Geteuid()))
}

func peerUID(conn net.Conn, uid uint32) bool {
	raw, err := conn.(*net.UnixConn).SyscallConn()
	if err != nil {
		return false
	}
	var peer *unix.Ucred
	err = raw.Control(func(fd uintptr) {
		peer, _ = unix.GetsockoptUcred(int(fd), unix.SOL_SOCKET, unix.SO_PEERCRED)
	})
	return err == nil && peer != nil && peer.Uid == uid
}

func dial(ctx context.Context, path string) (net.Conn, error) {
	conn, err := (&net.Dialer{}).DialContext(ctx, "unix", path)
	if err != nil {
		return nil, err
	}
	uid := uint32(os.Geteuid())
	if path == systemSocket {
		uid = 0
	}
	if !peerUID(conn, uid) {
		conn.Close()
		return nil, errors.New("control: unexpected service identity")
	}
	return conn, err
}
