package cli

import (
	"context"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"time"
	"unsafe"

	"github.com/lanpus/lastgasp/internal/config"
	"github.com/spf13/cobra"
	"golang.org/x/sys/windows"
	"golang.org/x/sys/windows/svc"
	"golang.org/x/sys/windows/svc/mgr"
)

const serviceName = "LastGasp"
const serviceAccount = `NT SERVICE\LastGasp`

func addPlatformCommands(root *cobra.Command) {
	var operator string
	cmd := &cobra.Command{
		Use: "service ACTION", Short: "Manage the Windows recorder service",
		Args:      argsExit(cobra.MatchAll(cobra.ExactArgs(1), cobra.OnlyValidArgs)),
		ValidArgs: []string{"install", "start", "stop", "status", "remove", "run"},
		RunE: func(cmd *cobra.Command, args []string) error {
			if args[0] == "run" {
				return svc.Run(serviceName, windowsRecorder{operator: operator})
			}
			m, err := mgr.Connect()
			if err != nil {
				return err
			}
			defer m.Disconnect()
			if args[0] == "install" {
				return installWindows(m, operator)
			}
			s, err := m.OpenService(serviceName)
			if err != nil {
				return err
			}
			defer s.Close()
			state, err := s.Query()
			if err != nil {
				return err
			}
			switch args[0] {
			case "status":
				_, err = fmt.Fprintf(cmd.OutOrStdout(), "LastGasp service state %d, PID %d\n", state.State, state.ProcessId)
				return err
			case "start":
				if state.State == svc.Stopped {
					if err := s.Start(); err != nil {
						return err
					}
				}
				return waitService(cmd.Context(), s, svc.Running)
			case "stop", "remove":
				if state.State != svc.Stopped && state.State != svc.StopPending {
					if _, err := s.Control(svc.Stop); err != nil {
						return err
					}
				}
				if err := waitService(cmd.Context(), s, svc.Stopped); err != nil {
					return err
				}
				if args[0] == "remove" {
					return s.Delete()
				}
			}
			return nil
		},
	}
	cmd.Flags().StringVar(&operator, "operator", "", "Windows user SID allowed to open the desktop (defaults to the installing user)")
	root.AddCommand(cmd)
}

func installWindows(m *mgr.Mgr, operator string) error {
	if operator == "" {
		account, err := windows.GetCurrentProcessToken().GetTokenUser()
		if err != nil {
			return err
		}
		operator = account.User.Sid.String()
	}
	sid, err := windows.StringToSid(operator)
	if err != nil {
		return err
	}
	exe, err := os.Executable()
	if err != nil {
		return err
	}
	s, err := m.CreateService(serviceName, exe, mgr.Config{
		DisplayName: "LastGasp Network Recorder", StartType: mgr.StartAutomatic,
		ServiceStartName: serviceAccount, SidType: windows.SERVICE_SID_TYPE_UNRESTRICTED,
	}, "service", "run", "--operator", sid.String())
	if err != nil {
		return err
	}
	defer s.Close()
	if err := prepareServiceData(); err != nil {
		return errors.Join(err, s.Delete())
	}
	return nil
}

func serviceData() string {
	return filepath.Join(filepath.Dir(config.DefaultPath()), "data")
}

func serviceArgs() []string {
	// Capture is opt-in through the machine configuration. Keep the service
	// database under its protected data directory.
	return []string{"--control", "--db", filepath.Join(serviceData(), "lastgasp.db"), "--no-icmp"}
}

func prepareServiceData() error {
	sid, _, _, err := windows.LookupSID("", serviceAccount)
	if err != nil {
		return err
	}
	sddl := "D:P(A;OICI;FA;;;SY)(A;OICI;FA;;;BA)(A;OICI;FA;;;" + sid.String() + ")"
	sd, err := windows.SecurityDescriptorFromString(sddl)
	if err != nil {
		return err
	}
	dir := serviceData()
	if err := os.MkdirAll(filepath.Dir(dir), 0700); err != nil {
		return err
	}
	path, err := windows.UTF16PtrFromString(dir)
	if err != nil {
		return err
	}
	sa := &windows.SecurityAttributes{SecurityDescriptor: sd}
	sa.Length = uint32(unsafe.Sizeof(*sa))
	err = windows.CreateDirectory(path, sa)
	if err == nil {
		return nil
	}
	if !errors.Is(err, windows.ERROR_ALREADY_EXISTS) {
		return err
	}
	attrs, err := windows.GetFileAttributes(path)
	if err != nil || attrs&windows.FILE_ATTRIBUTE_REPARSE_POINT != 0 || attrs&windows.FILE_ATTRIBUTE_DIRECTORY == 0 {
		return errors.New("invalid service data directory")
	}
	old, err := windows.GetNamedSecurityInfo(dir, windows.SE_FILE_OBJECT, windows.DACL_SECURITY_INFORMATION)
	if err != nil {
		return err
	}
	if old.String() != sd.String() {
		return errors.New("service data directory has unexpected permissions")
	}
	return nil
}

func waitService(ctx context.Context, s *mgr.Service, target svc.State) error {
	ctx, cancel := context.WithTimeout(ctx, 30*time.Second)
	defer cancel()
	ticker := time.NewTicker(200 * time.Millisecond)
	defer ticker.Stop()
	for {
		state, err := s.Query()
		if err != nil || state.State == target {
			return err
		}
		if state.State == svc.Stopped {
			return fmt.Errorf("recorder stopped with exit code %d", state.Win32ExitCode)
		}
		select {
		case <-ctx.Done():
			return ctx.Err()
		case <-ticker.C:
		}
	}
}

type windowsRecorder struct {
	operator string
	run      func(context.Context, func()) error
}

func (r windowsRecorder) Execute(_ []string, requests <-chan svc.ChangeRequest, changes chan<- svc.Status) (bool, uint32) {
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	status := svc.Status{State: svc.StartPending, WaitHint: 30000}
	changes <- status
	ready := make(chan struct{})
	signalReady := func() { close(ready) }
	done := make(chan error, 1)
	go func() {
		if r.run != nil {
			done <- r.run(ctx, signalReady)
			return
		}
		cmd := serveCommand(r.operator, signalReady)
		cmd.SilenceErrors, cmd.SilenceUsage = true, true
		cmd.SetArgs(serviceArgs())
		done <- cmd.ExecuteContext(ctx)
	}()
	for {
		select {
		case <-ready:
			ready = nil
			if ctx.Err() == nil {
				status = svc.Status{State: svc.Running, Accepts: svc.AcceptStop | svc.AcceptShutdown}
				changes <- status
			}
		case request, ok := <-requests:
			if !ok || request.Cmd == svc.Stop || request.Cmd == svc.Shutdown {
				requests = nil
				status = svc.Status{State: svc.StopPending, WaitHint: 30000}
				changes <- status
				cancel()
			} else if request.Cmd == svc.Interrogate {
				changes <- status
			}
		case err := <-done:
			if err != nil && !errors.Is(err, context.Canceled) {
				return true, 1
			}
			return false, 0
		}
	}
}
