//go:build !linux && !windows

package control

import (
	"context"
	"errors"
	"net"
)

func DefaultEndpoint() string                                       { return "" }
func DesktopEndpoint() string                                       { return DefaultEndpoint() }
func ListenForOperator(path, operator string) (net.Listener, error) { return Listen(path) }
func Listen(string) (net.Listener, error) {
	return nil, errors.New("control: unsupported platform")
}
func dial(context.Context, string) (net.Conn, error) {
	return nil, errors.New("control: unsupported platform")
}
