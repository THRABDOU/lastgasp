package config

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestUnavailableCaptureStillAllowsHealthSettings(t *testing.T) {
	p, err := Setup(filepath.Join(t.TempDir(), "config.toml"))
	if err != nil {
		t.Fatal(err)
	}
	p.CaptureAvailable = false
	p.CaptureIssue = "Npcap unavailable"
	d := p.Draft
	d.Mode, d.Consent = "minimal", true
	if err := p.Review(d); err == nil || !strings.Contains(err.Error(), "Npcap") {
		t.Fatalf("missing setup guidance: %v", err)
	}
	d.Mode = "health"
	if err := p.Review(d); err != nil || !strings.Contains(p.TOML, "capture = false") {
		t.Fatalf("health settings: %v", err)
	}
}

func TestCaptureAdapterReviewRequiresConsent(t *testing.T) {
	p, err := Setup(filepath.Join(t.TempDir(), "config.toml"))
	if err != nil {
		t.Fatal(err)
	}
	p.CaptureAvailable = true
	d := p.Draft
	d.Mode, d.Interface, d.CaptureInterface = "minimal", "Ethernet", "Wi-Fi"
	if err := p.Review(d); err == nil {
		t.Fatal("saved capture without explicit consent")
	}
	d.Consent = true
	if err := p.Review(d); err != nil {
		t.Fatal(err)
	}
	s, err := Parse([]byte(p.TOML))
	if err != nil || !s.Capture || s.CaptureIface != "Wi-Fi" || s.Iface != "Ethernet" || s.CapturePromisc {
		t.Fatalf("unexpected capture settings: %+v, %v", s, err)
	}
}

func TestReviewAndRollback(t *testing.T) {
	path := filepath.Join(t.TempDir(), "config.toml")
	p, err := Setup(path)
	if err != nil {
		t.Fatal(err)
	}
	d := p.Draft
	d.Mode = "full"
	p.CaptureAvailable = true
	if err := p.Review(d); err == nil {
		t.Fatal("capture without consent")
	}
	d.Mode = "health"
	if err := p.Review(d); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(path); !os.IsNotExist(err) {
		t.Fatal("preview wrote settings")
	}
	if err := p.Save(); err != nil {
		t.Fatal(err)
	}
	if _, err := Preset(path, "balanced", true); err != nil {
		t.Fatal(err)
	}
	if err := p.Save(); err == nil {
		t.Fatal("stale preview overwrote a concurrent update")
	}
	if err := Restore(path); err != nil {
		t.Fatal(err)
	}
	s, err := Load(path, true)
	if err != nil || s.Capture || s.RingBytes != Defaults().RingBytes {
		t.Fatalf("rollback failed: %v", err)
	}
}
