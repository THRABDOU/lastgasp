package control

import (
	"context"
	"errors"
	"net"
	"strings"

	"github.com/Microsoft/go-winio"
	"golang.org/x/sys/windows"
)

func DefaultEndpoint() string { return `\\.\pipe\LastGasp-Control` }
func DesktopEndpoint() string { return DefaultEndpoint() }

func Listen(path string) (net.Listener, error) {
	return ListenForOperator(path, "")
}

func ListenForOperator(path, operator string) (net.Listener, error) {
	if !strings.HasPrefix(path, `\\.\pipe\`) {
		return nil, errors.New("control: expected a local named pipe")
	}
	user, err := windows.GetCurrentProcessToken().GetTokenUser()
	if err != nil {
		return nil, err
	}
	// The service account and local administrators are the only principals
	// allowed to read dashboard credentials from this pipe.
	acl := "D:P(D;;GA;;;NU)(A;;GA;;;SY)(A;;GA;;;BA)(A;;GA;;;" + user.User.Sid.String() + ")"
	if operator != "" {
		sid, err := windows.StringToSid(operator)
		if err != nil {
			return nil, err
		}
		acl += "(A;;GRGW;;;" + sid.String() + ")"
	}
	return winio.ListenPipe(path, &winio.PipeConfig{SecurityDescriptor: acl})
}

func dial(ctx context.Context, path string) (net.Conn, error) {
	if !strings.HasPrefix(path, `\\.\pipe\`) {
		return nil, errors.New("control: expected a local named pipe")
	}
	return winio.DialPipeContext(ctx, path)
}
