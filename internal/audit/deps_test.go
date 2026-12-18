// Package audit holds the supply-chain and egress assertions for LastGasp.
//
// deps_test.go audits every Go module in the build list against a small SPDX
// allowlist and keeps docs/dependencies.md in sync with `go list -m all`.
// egress_test.go parses the source of the pure/offline packages and the CLI
// to prove they contain no outbound network calls beyond the loopback API
// client and the explicit, user-invoked measurement paths.
package audit

import (
	"bytes"
	"encoding/json"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"sort"
	"strings"
	"testing"
)

// allowedLicenses is the complete SPDX allowlist. Anything else fails the
// audit so a new dependency cannot slip in without a conscious decision.
var allowedLicenses = map[string]bool{
	"Apache-2.0":   true,
	"MIT":          true,
	"BSD-2-Clause": true,
	"BSD-3-Clause": true,
	"ISC":          true,
	"MPL-2.0":      true,
	"Unlicense":    true,
	"CC0-1.0":      true,
}

type moduleInfo struct {
	Path    string
	Version string
	Dir     string
	Main    bool
	Replace *struct {
		Path    string
		Version string
		Dir     string
	}
}

type dependency struct {
	Path    string
	Version string
	License string
}

func repoRoot(t *testing.T) string {
	t.Helper()
	dir, err := os.Getwd()
	if err != nil {
		t.Fatalf("getwd: %v", err)
	}
	for {
		if _, err := os.Stat(filepath.Join(dir, "go.mod")); err == nil {
			return dir
		}
		parent := filepath.Dir(dir)
		if parent == dir {
			t.Fatal("go.mod not found above the test directory")
		}
		dir = parent
	}
}

// listModules runs `go list -m -json all` in the repository root and decodes
// the stream of JSON objects it prints.
func listModules(t *testing.T, root string) []moduleInfo {
	t.Helper()
	cmd := exec.Command("go", "list", "-m", "-json", "all")
	cmd.Dir = root
	var stdout, stderr bytes.Buffer
	cmd.Stdout = &stdout
	cmd.Stderr = &stderr
	if err := cmd.Run(); err != nil {
		t.Fatalf("go list -m -json all: %v\n%s", err, stderr.String())
	}
	dec := json.NewDecoder(&stdout)
	var mods []moduleInfo
	for {
		var m moduleInfo
		if err := dec.Decode(&m); err == io.EOF {
			break
		} else if err != nil {
			t.Fatalf("decode go list output: %v", err)
		}
		mods = append(mods, m)
	}
	return mods
}

// classifyLicense maps the text of a license file to an SPDX identifier on
// the allowlist. It recognises the standard wording of the licenses the Go
// ecosystem actually uses.
func classifyLicense(text string) (string, bool) {
	lower := strings.ToLower(text)
	switch {
	case strings.Contains(lower, "apache license") && strings.Contains(lower, "version 2.0"):
		return "Apache-2.0", true
	case strings.Contains(lower, "mozilla public license") && strings.Contains(lower, "2.0"):
		return "MPL-2.0", true
	case strings.Contains(lower, "permission is hereby granted, free of charge"):
		return "MIT", true
	case strings.Contains(lower, "redistribution and use in source and binary forms"):
		if strings.Contains(lower, "neither the name") || strings.Contains(lower, "may not be used to endorse or promote") {
			return "BSD-3-Clause", true
		}
		return "BSD-2-Clause", true
	case strings.Contains(lower, "permission to use, copy, modify") && strings.Contains(lower, "with or without fee"):
		return "ISC", true
	case strings.Contains(lower, "free and unencumbered software released into the public domain"):
		return "Unlicense", true
	case strings.Contains(lower, "cc0 1.0 universal"):
		return "CC0-1.0", true
	}
	return "", false
}

// licenseFile picks the module's primary license file. LICENSE-3RD-PARTY.md,
// LICENSE-GO and friends are notices about bundled code, not the module's own
// license, so only the primary names are considered.
func licenseFile(dir string) string {
	candidates := []string{
		"LICENSE", "LICENSE.txt", "LICENSE.md", "LICENSE.rst",
		"LICENCE", "LICENCE.txt", "LICENCE.md",
		"COPYING", "COPYING.txt", "COPYING.md",
		"LICENSE-MIT", "LICENSE-APACHE", "LICENSE-2.0.txt",
	}
	for _, name := range candidates {
		p := filepath.Join(dir, name)
		if fi, err := os.Stat(p); err == nil && !fi.IsDir() {
			return p
		}
	}
	// Fall back to a case-insensitive match of the same prefixes, skipping
	// obvious third-party notice files.
	entries, err := os.ReadDir(dir)
	if err != nil {
		return ""
	}
	for _, e := range entries {
		if e.IsDir() {
			continue
		}
		upper := strings.ToUpper(e.Name())
		if !strings.HasPrefix(upper, "LICENSE") && !strings.HasPrefix(upper, "LICENCE") && !strings.HasPrefix(upper, "COPYING") {
			continue
		}
		if strings.Contains(upper, "3RD") || strings.Contains(upper, "THIRD") || strings.HasSuffix(upper, ".GO") || strings.HasSuffix(upper, ".MD") && upper != "LICENSE.MD" {
			continue
		}
		return filepath.Join(dir, e.Name())
	}
	return ""
}

// auditModules checks every module in the build list and returns the
// dependency table rows.
func auditModules(t *testing.T, root string) []dependency {
	t.Helper()
	mods := listModules(t, root)
	needDownload := false
	for _, m := range mods {
		if m.Dir == "" && (m.Replace == nil || m.Replace.Dir == "") {
			needDownload = true
			break
		}
	}
	if needDownload {
		// The build list is the same on every platform, but the module cache is
		// not: only modules already extracted have a Dir, and plain
		// `go mod download` skips modules that are only needed by dependencies'
		// tests. `go mod download all` fetches the whole build list, so the
		// audit (and the generated doc) does not depend on what an earlier
		// build happened to fetch.
		cmd := exec.Command("go", "mod", "download", "all")
		cmd.Dir = root
		var stderr bytes.Buffer
		cmd.Stderr = &stderr
		if err := cmd.Run(); err != nil {
			t.Fatalf("go mod download all (to audit modules missing from the cache): %v\n%s", err, stderr.String())
		}
		mods = listModules(t, root)
	}
	var deps []dependency
	for _, m := range mods {
		dir := m.Dir
		version := m.Version
		path := m.Path
		if m.Replace != nil {
			if m.Replace.Dir != "" {
				dir = m.Replace.Dir
			}
			if m.Replace.Version != "" {
				version = m.Replace.Version
			}
			if m.Replace.Path != "" {
				path = m.Path + " => " + m.Replace.Path
			}
		}
		if dir == "" {
			t.Errorf("module %s %s: no source directory in the module cache after go mod download all", path, version)
			continue
		}
		if m.Main {
			version = "(main)"
		}
		licPath := licenseFile(dir)
		if licPath == "" {
			t.Errorf("module %s %s: no license file in %s", path, version, dir)
			continue
		}
		data, err := os.ReadFile(licPath)
		if err != nil {
			t.Errorf("module %s: read %s: %v", path, licPath, err)
			continue
		}
		license, ok := classifyLicense(string(data))
		if !ok {
			t.Errorf("module %s %s: unrecognised license text in %s", path, version, licPath)
			continue
		}
		if !allowedLicenses[license] {
			t.Errorf("module %s %s: license %s is not on the allowlist", path, version, license)
			continue
		}
		deps = append(deps, dependency{Path: path, Version: version, License: license})
	}
	sort.Slice(deps, func(i, j int) bool { return deps[i].Path < deps[j].Path })
	return deps
}

func TestLicensesAllowlisted(t *testing.T) {
	root := repoRoot(t)
	deps := auditModules(t, root)
	if len(deps) < 10 {
		t.Fatalf("only %d modules audited; go list likely returned nothing useful", len(deps))
	}
	// Every direct dependency must be present with the expected license, so a
	// silent go list failure or a skipped module cannot make the audit pass.
	want := map[string]string{
		"github.com/google/gopacket":     "BSD-3-Clause",
		"github.com/mdlayher/wifi":       "MIT",
		"github.com/miekg/dns":           "BSD-3-Clause",
		"github.com/spf13/cobra":         "Apache-2.0",
		"github.com/vishvananda/netlink": "Apache-2.0",
		"golang.org/x/net":               "BSD-3-Clause",
		"golang.org/x/sys":               "BSD-3-Clause",
		"modernc.org/sqlite":             "BSD-3-Clause",
	}
	got := map[string]string{}
	for _, d := range deps {
		got[d.Path] = d.License
	}
	for path, lic := range want {
		if got[path] != lic {
			t.Errorf("direct dependency %s: license = %q, want %q", path, got[path], lic)
		}
	}
	t.Logf("audited %d modules; all licenses are on the allowlist", len(deps))
}

func dependenciesDoc(deps []dependency) string {
	var b strings.Builder
	b.WriteString("# Third-party dependencies\n\n")
	b.WriteString("<!-- Generated by `UPDATE_DEPS=1 go test ./internal/audit`. Do not edit by hand. -->\n\n")
	b.WriteString("LastGasp itself is Apache-2.0 (see [LICENSE](../LICENSE)). The table below lists every Go\n")
	b.WriteString("module in the build list, with the license detected from the module's own license\n")
	b.WriteString("file by `internal/audit/deps_test.go` (the test downloads any module missing from\n")
	b.WriteString("the cache so the list does not depend on what was built earlier).\n\n")
	b.WriteString("The audit fails when a module has no license file, when its text is not recognised, or\n")
	b.WriteString("when the detected license is outside the allowlist: Apache-2.0, MIT, BSD-2-Clause,\n")
	b.WriteString("BSD-3-Clause, ISC, MPL-2.0, Unlicense, CC0-1.0. MPL-2.0 (used by\n")
	b.WriteString("`github.com/hashicorp/golang-lru/v2`, an indirect dependency) is file-level copyleft:\n")
	b.WriteString("it only asks that changes to that module's own files stay under MPL-2.0, which is\n")
	b.WriteString("compatible with shipping it unmodified inside an Apache-2.0 binary.\n\n")
	b.WriteString("The browser UI's build-time dependencies under `web/node_modules` are not part of the\n")
	b.WriteString("Go module graph. The built assets embed React and uPlot, both MIT licensed; the UI is\n")
	b.WriteString("served from the binary and never fetched from a CDN.\n\n")
	b.WriteString("| Module | Version | License |\n")
	b.WriteString("| --- | --- | --- |\n")
	for _, d := range deps {
		fmt.Fprintf(&b, "| `%s` | %s | %s |\n", d.Path, d.Version, d.License)
	}
	return b.String()
}

// TestDependenciesDocInSync keeps docs/dependencies.md equal to what the audit
// sees. Regenerate with: UPDATE_DEPS=1 go test ./internal/audit
func TestDependenciesDocInSync(t *testing.T) {
	root := repoRoot(t)
	deps := auditModules(t, root)
	want := dependenciesDoc(deps)
	path := filepath.Join(root, "docs", "dependencies.md")
	if os.Getenv("UPDATE_DEPS") == "1" {
		if err := os.WriteFile(path, []byte(want), 0o644); err != nil {
			t.Fatalf("write %s: %v", path, err)
		}
		t.Logf("wrote %s (%d modules)", path, len(deps))
		return
	}
	got, err := os.ReadFile(path)
	if err != nil {
		t.Fatalf("read %s: %v (run UPDATE_DEPS=1 go test ./internal/audit to create it)", path, err)
	}
	if string(got) != want {
		t.Errorf("docs/dependencies.md is out of date with go list -m all.\nRun: UPDATE_DEPS=1 go test ./internal/audit\n--- got ---\n%s\n--- want ---\n%s", got, want)
	}
}
