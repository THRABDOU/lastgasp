package cli

import (
	"context"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/lanpus/lastgasp/internal/config"
	"golang.org/x/sys/windows/svc"
)

func TestWindowsServiceCaptureOptIn(t *testing.T) {
	t.Setenv("ProgramData", t.TempDir())
	t.Setenv("LASTGASP_DB", "")
	for _, enabled := range []bool{false, true} {
		if enabled {
			if err := config.Update(config.DefaultPath(), []byte("capture = true\ncapture_profile = 'minimal'\ncapture_iface = 'Wi-Fi'\n")); err != nil {
				t.Fatal(err)
			}
		}
		cmd := serveCommand("", nil)
		if err := cmd.ParseFlags(serviceArgs()); err != nil {
			t.Fatal(err)
		}
		_, opts, err := resolveSettings(cmd)
		if err != nil || opts.Capture.Enabled != enabled || !opts.NoICMP || opts.DBPath != filepath.Join(serviceData(), "lastgasp.db") {
			t.Fatalf("service settings: %+v, %v", opts, err)
		}
		if enabled && opts.Capture.Interface != "Wi-Fi" {
			t.Fatal("saved capture adapter was ignored")
		}
	}
	if _, err := os.Stat(serviceData()); !os.IsNotExist(err) {
		t.Fatal("resolving settings created the service database")
	}
}

func TestWindowsServiceLifecycle(t *testing.T) {
	requests := make(chan svc.ChangeRequest, 1)
	changes := make(chan svc.Status, 4)
	done := make(chan uint32, 1)
	recorder := windowsRecorder{run: func(ctx context.Context, ready func()) error {
		ready()
		<-ctx.Done()
		return nil
	}}
	go func() {
		_, code := recorder.Execute(nil, requests, changes)
		done <- code
	}()
	defer close(requests)
	for _, want := range []svc.State{svc.StartPending, svc.Running, svc.StopPending} {
		select {
		case status := <-changes:
			if status.State != want {
				t.Fatalf("state %d, expected %d", status.State, want)
			}
			if want == svc.Running {
				requests <- svc.ChangeRequest{Cmd: svc.Shutdown}
			}
		case <-time.After(3 * time.Second):
			t.Fatal("service did not report its state")
		}
	}
	select {
	case code := <-done:
		if code != 0 {
			t.Fatal("failed clean shutdown")
		}
	case <-time.After(3 * time.Second):
		t.Fatal("recorder did not stop")
	}
}
