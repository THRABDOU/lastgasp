package config

import (
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"
	"time"

	"github.com/lanpus/lastgasp/internal/daemon"
)

func loadFile(t *testing.T, text string) (Settings, error) {
	t.Helper()
	path := filepath.Join(t.TempDir(), "config.toml")
	if err := os.WriteFile(path, []byte(text), 0600); err != nil {
		t.Fatal(err)
	}
	return Load(path, true)
}

func TestMissingConfig(t *testing.T) {
	t.Setenv("LASTGASP_DB", "")
	path := filepath.Join(t.TempDir(), "missing.toml")
	s, err := Load(path, false)
	if err != nil || !reflect.DeepEqual(s, Defaults()) {
		t.Fatalf("missing default file: %+v, %v", s, err)
	}
	if _, err := Load(path, true); err == nil {
		t.Fatal("missing explicit file accepted")
	}
	opts, err := s.DaemonOptions()
	if err != nil {
		t.Fatal(err)
	}
	defaults := daemon.DefaultOptions()
	if opts.DBPath != defaults.DBPath || opts.Timeout != defaults.Timeout ||
		opts.IntervalInternet != defaults.IntervalInternet || opts.Capture.Enabled ||
		opts.Capture.RingBytes != 64<<20 || opts.Capture.RingAge != 10*time.Minute ||
		!reflect.DeepEqual(opts.InternetTargets, defaults.InternetTargets) {
		t.Fatalf("unexpected defaults: %+v", opts)
	}
}

func TestPresetsAndUnits(t *testing.T) {
	for _, tc := range []struct {
		text string
		size int64
	}{
		{`preset = "lightweight"`, 32 << 20},
		{`preset = "balanced"`, 128 << 20},
		{`preset = "advanced"`, 256 << 20},
		{`preset = "custom"`, 64 << 20},
		{"capture_ring_bytes = '3 MiB'\npreset = 'advanced'", 3 << 20},
		{`capture_ring_bytes = "1GiB"`, 1 << 30},
		{`capture_ring_bytes = "2 KiB"`, 2 << 10},
		{`capture_ring_bytes = "512 B"`, 512},
		{`capture_ring_bytes = 8192`, 8192},
	} {
		t.Run(tc.text, func(t *testing.T) {
			s, err := loadFile(t, tc.text+"\ncapture_ring_age = '2m30s'\n")
			if err != nil {
				t.Fatal(err)
			}
			opts, err := s.DaemonOptions()
			if err != nil || opts.Capture.Enabled || opts.Capture.RingBytes != tc.size ||
				opts.Capture.RingAge != 150*time.Second {
				t.Fatalf("capture = %+v, error = %v", opts.Capture, err)
			}
		})
	}
}

func TestRetentionRequiresExplicitEnforcement(t *testing.T) {
	const policy = "[retention]\nraw_age = '48h'\ndisk_bytes = '1 GiB'\nreserve_bytes = '256 MiB'\n"
	for _, enabled := range []bool{false, true} {
		text := policy
		if enabled {
			text += "enforce = true\n"
		}
		s, err := loadFile(t, text)
		if err != nil {
			t.Fatal(err)
		}
		opts, err := s.DaemonOptions()
		if err != nil || (opts.Retention != nil) != enabled {
			t.Fatalf("retention = %+v, %v", opts.Retention, err)
		}
		if enabled && (opts.Retention.RawAge != 48*time.Hour || opts.Retention.DiskBytes != 1<<30 || opts.Retention.ReserveBytes != 256<<20) {
			t.Fatalf("unexpected policy: %+v", opts.Retention)
		}
	}
}

func TestDiskBudgetDoesNotGrantCaptureConsent(t *testing.T) {
	s, err := loadFile(t, "preset = 'balanced'\nrolling_disk = '2 GiB'\nsegment_size = '8 MiB'")
	if err != nil {
		t.Fatal(err)
	}
	opts, err := s.DaemonOptions()
	if err != nil || opts.Capture.Enabled || opts.Capture.DiskBytes != 2<<30 || opts.Capture.SegmentBytes != 8<<20 {
		t.Fatalf("disk policy: %+v, %v", opts.Capture, err)
	}
}

func TestInvalidSettings(t *testing.T) {
	for _, text := range []string{
		"preset = 'unknown'", "capture_ring_bytes = '5MB'", "capture_ring_bytes = '0 B'",
		"capture_ring_bytes = '9223372036854775807 GiB'", "capture_ring_bytes = -1",
		"capture_ring_age = '1d'", "timeout = '0s'", "gateway_interval = '-1s'",
		"parallel = 0", "budget = -1", "capture_profile = 'other'", "capture = 'true'",
		"db = ''", "addr = '0.0.0.0:8787'", "addr = '127.0.0.1:99999'",
		"targets = ['missing-port']", "app_targets = ['localhost:bad-port']",
		"targets = []", "dns_name = ''", "public_dns = 'bad-ip'",
		"[retention]\nraw_age = '1m'\nenforce = true", "[retention]\nraw_age = '48h'\nreserve_bytes = 0",
		"capture = true\ncapture = false", "typo = true", "rolling_disk = '1 KiB'",
		"segment_size = '8 MiB'", "rolling_disk = '16 MiB'\nsegment_size = '32 MiB'",
		"ui_token = 'private-value'", "ui_token = 'private-value'\n[",
	} {
		t.Run(text, func(t *testing.T) {
			s, err := loadFile(t, text)
			if err == nil {
				_, err = s.DaemonOptions()
			}
			if err == nil || strings.Contains(err.Error(), "private-value") {
				t.Fatalf("unexpected validation result: %v", err)
			}
		})
	}
}
