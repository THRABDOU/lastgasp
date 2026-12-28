package daemon

import (
	"context"
	"errors"
	"strings"
	"testing"
	"time"

	"github.com/lanpus/lastgasp/internal/platform"
	"github.com/lanpus/lastgasp/internal/priv"
)

func TestMissingNpcapKeepsHealthMonitoring(t *testing.T) {
	if !errors.Is(platform.CaptureAvailability(), priv.ErrCaptureUnavailable) {
		t.Skip("requires an absent or incompatible Npcap installation")
	}
	opts := fastOptions(t)
	opts.Capture.Enabled = true
	r := startDaemon(t, opts)
	waitFor(t, 3*time.Second, "health probes with unavailable capture", func() bool {
		status := r.d.Status(context.Background())
		return status.DaemonRunning && status.Probes["internet"].OK > 0 &&
			status.Capture.Enabled && !status.Capture.Running &&
			strings.Contains(status.Capture.LastError, "Npcap unavailable")
	})
	if r.d.capture.status().Ring.Packets != 0 {
		t.Fatal("unexpected evidence with no capture driver")
	}
}
