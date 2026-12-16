package cli

import (
	"bytes"
	"errors"
	"strings"
	"testing"
)

func runCLI(args ...string) (stdout string, err error) {
	root := NewRoot()
	var out bytes.Buffer
	root.SetOut(&out)
	root.SetErr(&out)
	root.SetArgs(args)
	err = root.Execute()
	return out.String(), err
}

func exitCodeOf(t *testing.T, err error) int {
	t.Helper()
	if err == nil {
		return 0
	}
	var ee *exitError
	if !errors.As(err, &ee) {
		t.Fatalf("error is not an exitError: %v", err)
	}
	return ee.code
}

func TestVersionCommand(t *testing.T) {
	out, err := runCLI("version")
	if err != nil {
		t.Fatalf("version failed: %v", err)
	}
	if !strings.Contains(out, "lastgasp v") || !strings.Contains(out, "commit") {
		t.Errorf("unexpected version output: %q", out)
	}
}

func TestDoctorHelpListsTheContract(t *testing.T) {
	out, err := runCLI("doctor", "--help")
	if err != nil {
		t.Fatalf("doctor --help failed: %v", err)
	}
	for _, flag := range []string{"--json", "--timeout", "--iface", "--target", "--public-dns", "--dns-name", "--no-icmp"} {
		if !strings.Contains(out, flag) {
			t.Errorf("doctor --help missing %s", flag)
		}
	}
	if !strings.Contains(out, "Exit codes: 0 healthy, 1 degraded or unknown, 2 broken") {
		t.Errorf("doctor --help does not document exit codes:\n%s", out)
	}
}

func TestDoctorRejectsMalformedTargetAsUsageError(t *testing.T) {
	_, err := runCLI("doctor", "--target", "no-port-here")
	if code := exitCodeOf(t, err); code != ExitUsage {
		t.Fatalf("exit code = %d, want %d (err: %v)", code, ExitUsage, err)
	}
}

func TestUnknownCommandIsUsageError(t *testing.T) {
	_, err := runCLI("frobnicate")
	if err == nil {
		t.Fatal("unknown command succeeded")
	}
	if Execute := err; strings.Contains(Execute.Error(), "exit status") {
		t.Fatalf("unexpected error shape: %v", Execute)
	}
}
