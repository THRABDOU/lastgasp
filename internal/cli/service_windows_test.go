package cli

import (
	"context"
	"testing"
	"time"

	"golang.org/x/sys/windows/svc"
)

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
