package config

import (
	"os"
	"path/filepath"
	"testing"
)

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
