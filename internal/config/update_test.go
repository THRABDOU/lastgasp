package config

import (
	"os"
	"path/filepath"
	"testing"
)

func TestUpdatePreservesLastWorkingFile(t *testing.T) {
	path := filepath.Join(t.TempDir(), "config.toml")
	first := []byte("# retain this comment\nno_icmp = true\n")
	second := []byte("preset = 'balanced'\n[retention]\nraw_age = '48h'\n")
	for _, data := range [][]byte{first, second, second} {
		if err := Update(path, data); err != nil {
			t.Fatal(err)
		}
	}
	for _, invalid := range []string{"", "[", "capture = 'yes'", "timeout = '0s'", "[retention]\nraw_age = '-1h'"} {
		if err := Update(path, []byte(invalid)); err == nil {
			t.Fatalf("invalid update accepted: %s", invalid)
		}
	}
	for name, want := range map[string][]byte{path: second, path + ".bak": first} {
		got, err := os.ReadFile(name)
		if err != nil || string(got) != string(want) {
			t.Fatalf("%s: %q, %v", name, got, err)
		}
	}
}

func TestUpdatePreservesUnrelatedFiles(t *testing.T) {
	path := filepath.Join(t.TempDir(), "config.toml")
	if err := Update(path, []byte("timeout = '1s'")); err != nil {
		t.Fatal(err)
	}
	for _, name := range []string{path + ".bak", path} {
		if err := os.WriteFile(name, []byte("unrelated file"), 0600); err != nil {
			t.Fatal(err)
		}
		if err := Update(path, []byte("timeout = '2s'")); err == nil {
			t.Fatal("replaced an unrelated file")
		}
		if data, err := os.ReadFile(name); err != nil || string(data) != "unrelated file" {
			t.Fatalf("file changed: %q, %v", data, err)
		}
	}
}

func TestUpdateRejectsConflicts(t *testing.T) {
	path := filepath.Join(t.TempDir(), "config.toml")
	if err := Update(path, []byte("timeout = '1s'")); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path+".lock", nil, 0600); err != nil {
		t.Fatal(err)
	}
	if err := Update(path, []byte("timeout = '2s'")); err == nil {
		t.Fatal("concurrent update succeeded")
	}
	if err := os.Remove(path + ".lock"); err != nil {
		t.Fatal(err)
	}
	if err := os.Mkdir(path+".bak", 0700); err != nil {
		t.Fatal(err)
	}
	if err := Update(path, []byte("timeout = '2s'")); err == nil {
		t.Fatal("updated despite failed backup")
	}
	if data, err := os.ReadFile(path); err != nil || string(data) != "timeout = '1s'" {
		t.Fatalf("original changed: %q, %v", data, err)
	}
}
