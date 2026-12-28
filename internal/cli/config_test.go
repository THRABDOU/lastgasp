package cli

import (
	"context"
	"fmt"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"
	"time"

	"github.com/pelletier/go-toml/v2"

	"github.com/lanpus/lastgasp/internal/config"
)

func TestServeAndStatusShareConfig(t *testing.T) {
	t.Setenv("LASTGASP_DB", "")
	dir := t.TempDir()
	path := filepath.Join(dir, "config.toml")
	db := filepath.Join(dir, "history.db")
	data := fmt.Sprintf("db = '%s'\naddr = '127.0.0.1:0'\nno_ui = true\n", db)
	if err := os.WriteFile(path, []byte(data), 0600); err != nil {
		t.Fatal(err)
	}
	if _, err := runCLI("config", "validate", "--config", path); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(db); !os.IsNotExist(err) {
		t.Fatal("validation created a database")
	}
	// Cancel before starting any network probes. Serve still resolves the
	// settings, binds an ephemeral loopback port and initializes the store.
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	root := NewRoot()
	root.SetArgs([]string{"serve", "--config", path})
	if err := root.ExecuteContext(ctx); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(db + ".token"); !os.IsNotExist(err) {
		t.Fatal("no_ui created a token")
	}
	out, err := runCLI("status", "--offline", "--config", path)
	if err != nil || !strings.Contains(out, `"source": "db"`) {
		t.Fatalf("status: %s, %v", out, err)
	}
}

func TestConfigPrecedence(t *testing.T) {
	t.Setenv("LASTGASP_DB", "environment.db")
	path := filepath.Join(t.TempDir(), "config.toml")
	data := `preset = "balanced"
db = "saved.db"
addr = "127.0.0.1:9000"
capture = true
capture_ring_bytes = "12 MiB"
timeout = "250ms"
targets = ["saved.example:80"]
app_targets = ["app.example:443"]
no_ui = true
`
	if err := os.WriteFile(path, []byte(data), 0600); err != nil {
		t.Fatal(err)
	}
	show := func(flags ...string) config.Settings {
		t.Helper()
		out, err := runCLI(append([]string{"config", "show", "--config", path}, flags...)...)
		if err != nil {
			t.Fatal(err)
		}
		var s config.Settings
		if err := toml.Unmarshal([]byte(out), &s); err != nil {
			t.Fatal(err)
		}
		return s
	}
	s := show()
	if s.DB != "environment.db" || s.Addr != "127.0.0.1:9000" || !s.Capture || !s.NoUI ||
		s.RingBytes != 12<<20 || time.Duration(s.Timeout) != 250*time.Millisecond ||
		!reflect.DeepEqual(s.Targets, []string{"saved.example:80"}) {
		t.Fatalf("saved settings: %+v", s)
	}
	s = show("--db", "service.db", "--addr", "127.0.0.1:8787", "--capture=false", "--no-ui=false",
		"--capture-ring-bytes", "67108864", "--timeout", "1s", "--target", "a:443", "--target", "b:80")
	if s.DB != "service.db" || s.Addr != "127.0.0.1:8787" || s.Capture || s.NoUI ||
		s.RingBytes != 64<<20 || time.Duration(s.Timeout) != time.Second ||
		!reflect.DeepEqual(s.Targets, []string{"a:443", "b:80"}) ||
		!reflect.DeepEqual(s.AppTargets, []string{"app.example:443"}) {
		t.Fatalf("explicit settings: %+v", s)
	}
}

func TestConfigChecksBeforeStartup(t *testing.T) {
	t.Setenv("LASTGASP_DB", "")
	dir := t.TempDir()
	path := filepath.Join(dir, "config.toml")
	db := filepath.Join(dir, "recorder.db")
	for _, tc := range []struct {
		content string
		want    string
	}{
		{"addr = '0.0.0.0:8787'", "loopback"},
		{"ui_token = 'private-value'", "unknown setting"},
		{"rolling_disk = '2 GiB'", "unavailable"},
	} {
		if err := os.WriteFile(path, []byte(tc.content), 0600); err != nil {
			t.Fatal(err)
		}
		for _, args := range [][]string{{"config", "validate"}, {"config", "show"}, {"serve"}} {
			out, err := runCLI(append(args, "--config", path, "--db", db)...)
			msg := errText(out, err)
			if exitCodeOf(t, err) != ExitUsage || !strings.Contains(msg, tc.want) || strings.Contains(msg, "private-value") {
				t.Fatalf("%v: %s", args, msg)
			}
		}
	}
	for _, file := range []string{db, db + ".token"} {
		if _, err := os.Stat(file); !os.IsNotExist(err) {
			t.Fatalf("unexpected side effect: %s", file)
		}
	}
}
