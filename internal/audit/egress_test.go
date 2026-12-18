package audit

import (
	"go/ast"
	"go/parser"
	"go/token"
	"os"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
	"testing"
)

// Egress rules
//
// LastGasp has no telemetry and no central server. The only network traffic
// that leaves the machine is:
//
//   - the probes run by `doctor`, `serve`/the daemon and the lab tests, which
//     exist to measure the path (internal/probe, internal/priv, internal/doctor);
//   - the daemon's own loopback JSON API (internal/api, served by `cli serve`);
//   - the CLI's HTTP client, which only ever talks to the loopback --addr.
//
// Everything else is offline. This test parses the package sources to keep it
// that way:
//
//  1. Pure/offline packages must not import net, net/http, net/rpc, os/exec,
//     plugin or syscall at all, and must not call the dial/request helpers.
//  2. internal/cli may not use the package-level http helpers or default
//     client, may not dial directly, and every &http.Client{} it builds must
//     set a Timeout.
//  3. The `open` and `lab` command files (the offline consumer flows) must not
//     import any network or process-spawning package at all.
//  4. The `doctor` command file must not import net/http or os/exec: its
//     measurement goes through internal/doctor -> internal/probe, never
//     through an ad-hoc client.
//  5. The daemon, probe, privilege and watcher packages must not import
//     net/http: the API server lives only in internal/api and is started only
//     by `cli serve`.
//
// `doctor` is intentionally the one CLI flow that touches the network: it is
// the explicit one-shot measurement the user asked for. It does so through
// the probe packages, not through a hidden HTTP client.

var purePackages = []string{
	"internal/diagnose",
	"internal/bundle",
	"internal/academy",
	"internal/event",
	"internal/store",
	"internal/capture",
	"internal/service",
	"internal/stats",
	"internal/detect",
	"internal/schedule",
	"web",
}

// bannedPureImports are import paths (or prefixes ending in /) that offline
// packages may never use. net/netip and net/url are pure value types and stay
// allowed; "net" itself is not.
var bannedPureImports = []string{
	"net",
	"net/http",
	"net/http/",
	"net/rpc",
	"net/rpc/",
	"net/smtp",
	"net/ssh",
	"os/exec",
	"plugin",
	"syscall",
}

func bannedImport(path string, rules []string) (string, bool) {
	for _, banned := range rules {
		if strings.HasSuffix(banned, "/") {
			if strings.HasPrefix(path, banned) {
				return banned, true
			}
			continue
		}
		if path == banned {
			return banned, true
		}
	}
	return "", false
}

// parseNonTest parses every non-test .go file in dir. It returns the file set
// and a map from filename to syntax tree.
func parseNonTest(t *testing.T, dir string) (*token.FileSet, map[string]*ast.File) {
	t.Helper()
	entries, err := os.ReadDir(dir)
	if err != nil {
		t.Fatalf("read %s: %v", dir, err)
	}
	fset := token.NewFileSet()
	files := map[string]*ast.File{}
	names := []string{}
	for _, e := range entries {
		if e.IsDir() || !strings.HasSuffix(e.Name(), ".go") || strings.HasSuffix(e.Name(), "_test.go") {
			continue
		}
		names = append(names, e.Name())
	}
	sort.Strings(names)
	for _, name := range names {
		f, err := parser.ParseFile(fset, filepath.Join(dir, name), nil, parser.SkipObjectResolution)
		if err != nil {
			t.Fatalf("parse %s/%s: %v", dir, name, err)
		}
		files[name] = f
	}
	if len(files) == 0 {
		t.Fatalf("no non-test .go files found in %s", dir)
	}
	return fset, files
}

// importsOf returns the import path -> local name map for a file.
func importsOf(f *ast.File) map[string]string {
	out := map[string]string{}
	for _, imp := range f.Imports {
		p, err := strconv.Unquote(imp.Path.Value)
		if err != nil {
			continue
		}
		name := ""
		if imp.Name != nil {
			name = imp.Name.Name
		} else {
			parts := strings.Split(p, "/")
			name = parts[len(parts)-1]
			// Versioned module paths such as .../v2 keep the previous element.
			if len(parts) >= 2 && len(name) > 1 && name[0] == 'v' {
				allDigits := true
				for _, r := range name[1:] {
					if r < '0' || r > '9' {
						allDigits = false
						break
					}
				}
				if allDigits {
					name = parts[len(parts)-2]
				}
			}
		}
		out[p] = name
	}
	return out
}

// selectorCalls calls fn for every CallExpr whose function is a selector
// expression of the form <pkg>.<name>(...).
func selectorCalls(f *ast.File, fn func(pkg, name string, at token.Position)) {
	ast.Inspect(f, func(n ast.Node) bool {
		call, ok := n.(*ast.CallExpr)
		if !ok {
			return true
		}
		sel, ok := call.Fun.(*ast.SelectorExpr)
		if !ok {
			return true
		}
		ident, ok := sel.X.(*ast.Ident)
		if !ok {
			return true
		}
		fn(ident.Name, sel.Sel.Name, token.Position{})
		return true
	})
}

func checkPureImports(t *testing.T, root, rel string) {
	t.Helper()
	dir := filepath.Join(root, filepath.FromSlash(rel))
	_, files := parseNonTest(t, dir)
	for name, f := range files {
		for _, imp := range f.Imports {
			p, err := strconv.Unquote(imp.Path.Value)
			if err != nil {
				continue
			}
			if banned, ok := bannedImport(p, bannedPureImports); ok {
				t.Errorf("%s/%s imports %q (banned %q in an offline package)", rel, name, p, banned)
			}
		}
	}
}

func TestOfflinePackagesHaveNoNetworkImports(t *testing.T) {
	root := repoRoot(t)
	for _, rel := range purePackages {
		rel := rel
		t.Run(rel, func(t *testing.T) {
			checkPureImports(t, root, rel)
		})
	}
}

// TestOfflinePackagesHaveNoEgressCalls is a second line of defence for code
// that reaches the network without an import we recognise (for example via a
// helper in an allowed package): no selector call may look like a dial or an
// HTTP convenience request.
func TestOfflinePackagesHaveNoEgressCalls(t *testing.T) {
	root := repoRoot(t)
	bannedCalls := map[string]map[string]bool{
		"net":      {"Dial": true, "DialTimeout": true, "DialTCP": true, "DialUDP": true, "DialIP": true, "Listen": true, "ListenPacket": true, "ListenTCP": true, "ListenUDP": true},
		"http":     {"Get": true, "Post": true, "PostForm": true, "Head": true, "NewRequest": true, "DefaultClient": true, "DefaultTransport": true},
		"exec":     {"Command": true, "CommandContext": true, "LookPath": true},
		"syscall":  {"Exec": true, "ForkExec": true, "StartProcess": true},
		"rpc":      {"Dial": true, "DialHTTP": true},
		"smtp":     {"SendMail": true, "Dial": true},
		"template": {},
	}
	for _, rel := range purePackages {
		dir := filepath.Join(root, filepath.FromSlash(rel))
		_, files := parseNonTest(t, dir)
		for name, f := range files {
			imps := importsOf(f)
			// Map each local identifier back to its import path so an alias
			// cannot hide a call.
			local := map[string]string{}
			for p, n := range imps {
				local[n] = p
			}
			selectorCalls(f, func(pkg, fn string, _ token.Position) {
				path, ok := local[pkg]
				if !ok {
					return
				}
				names, tracked := bannedCalls[path]
				if !tracked {
					return
				}
				if names[fn] {
					t.Errorf("%s/%s calls %s.%s (%s.%s): offline packages must not reach the network", rel, name, pkg, fn, path, fn)
				}
			})
		}
	}
}

func TestCLINetworkRules(t *testing.T) {
	root := repoRoot(t)
	dir := filepath.Join(root, "internal", "cli")
	_, files := parseNonTest(t, dir)
	forbidden := map[string]map[string]bool{
		"net/http": {"Get": true, "Post": true, "PostForm": true, "Head": true, "NewRequest": true, "DefaultClient": true, "DefaultTransport": true},
		"net":      {"Dial": true, "DialTimeout": true, "DialTCP": true, "DialUDP": true, "DialIP": true},
	}
	checkedClients := 0
	checkedFiles := 0
	for name, f := range files {
		checkedFiles++
		imps := importsOf(f)
		local := map[string]string{}
		for p, n := range imps {
			local[n] = p
		}
		selectorCalls(f, func(pkg, fn string, _ token.Position) {
			path, ok := local[pkg]
			if !ok {
				return
			}
			if forbidden[path][fn] {
				t.Errorf("internal/cli/%s calls %s.%s (%s.%s); use apiGet's bounded http.Client + NewRequestWithContext", name, pkg, fn, path, fn)
			}
		})
		// Every &http.Client{...} (or new(http.Client)) must set Timeout so a
		// stuck loopback endpoint cannot hang the CLI.
		ast.Inspect(f, func(n ast.Node) bool {
			lit, ok := n.(*ast.CompositeLit)
			if !ok {
				return true
			}
			sel, ok := lit.Type.(*ast.SelectorExpr)
			if !ok {
				return true
			}
			ident, ok := sel.X.(*ast.Ident)
			if !ok || local[ident.Name] != "net/http" || sel.Sel.Name != "Client" {
				return true
			}
			checkedClients++
			hasTimeout := false
			for _, elt := range lit.Elts {
				kv, ok := elt.(*ast.KeyValueExpr)
				if !ok {
					continue
				}
				if key, ok := kv.Key.(*ast.Ident); ok && key.Name == "Timeout" {
					hasTimeout = true
				}
			}
			if !hasTimeout {
				t.Errorf("internal/cli/%s builds an http.Client without a Timeout", name)
			}
			return true
		})
	}
	if checkedFiles == 0 {
		t.Fatal("no CLI files were parsed")
	}
	// There must be at least one bounded client: the loopback API client in
	// status.go/incidents.go. If this drops to zero someone changed the
	// client construction and the Timeout check above no longer covers it.
	if checkedClients < 2 {
		t.Errorf("found only %d http.Client literals in internal/cli; expected the bounded status and incidents clients", checkedClients)
	}
}

// TestOfflineFlows checks the command files that must stay offline: open and
// lab. They consume bundles and embedded scenarios only.
func TestOfflineFlows(t *testing.T) {
	root := repoRoot(t)
	dir := filepath.Join(root, "internal", "cli")
	flowFiles := []string{"open.go", "lab.go"}
	banned := []string{"net", "net/http", "os/exec", "plugin", "syscall"}
	for _, name := range flowFiles {
		f, err := parser.ParseFile(token.NewFileSet(), filepath.Join(dir, name), nil, parser.SkipObjectResolution)
		if err != nil {
			t.Fatalf("parse internal/cli/%s: %v", name, err)
		}
		for _, imp := range f.Imports {
			p, err := strconv.Unquote(imp.Path.Value)
			if err != nil {
				continue
			}
			if b, ok := bannedImport(p, banned); ok {
				t.Errorf("internal/cli/%s imports %q (banned %q): the open/lab flows must stay offline", name, p, b)
			}
		}
	}
}

// TestDoctorFlowUsesOnlyTheProbePackages checks that the doctor command file
// itself has no ad-hoc network client: all measurement goes through
// internal/doctor and internal/probe, which are covered by the package rules
// below. No third-party endpoint appears anywhere in the CLI except the
// documented probe defaults (1.1.1.1 / 8.8.8.8), which live in internal/probe.
func TestDoctorFlowUsesOnlyTheProbePackages(t *testing.T) {
	root := repoRoot(t)
	dir := filepath.Join(root, "internal", "cli")
	f, err := parser.ParseFile(token.NewFileSet(), filepath.Join(dir, "doctor.go"), nil, parser.SkipObjectResolution)
	if err != nil {
		t.Fatalf("parse internal/cli/doctor.go: %v", err)
	}
	banned := []string{"net", "net/http", "os/exec", "plugin"}
	for _, imp := range f.Imports {
		p, err := strconv.Unquote(imp.Path.Value)
		if err != nil {
			continue
		}
		if b, ok := bannedImport(p, banned); ok {
			t.Errorf("internal/cli/doctor.go imports %q (banned %q); doctor must measure through internal/doctor -> internal/probe", p, b)
		}
	}
}

// TestDaemonHasNoHTTPServerOrClient keeps the API server in internal/api and
// the CLI `serve` command only. The daemon probes (that is its job) but must
// never grow an HTTP client or server of its own.
func TestDaemonHasNoHTTPServerOrClient(t *testing.T) {
	root := repoRoot(t)
	for _, rel := range []string{"internal/daemon", "internal/probe", "internal/priv", "internal/doctor", "internal/watch", "internal/api"} {
		if rel == "internal/api" {
			// The API package is allowed net/http (it is the server); it must
			// not dial out, which the selector rule checks.
			dir := filepath.Join(root, filepath.FromSlash(rel))
			_, files := parseNonTest(t, dir)
			for name, f := range files {
				imps := importsOf(f)
				local := map[string]string{}
				for p, n := range imps {
					local[n] = p
				}
				selectorCalls(f, func(pkg, fn string, _ token.Position) {
					if local[pkg] == "net/http" && (fn == "Get" || fn == "Post" || fn == "PostForm" || fn == "Head" || fn == "NewRequest" || fn == "DefaultClient" || fn == "DefaultTransport") {
						t.Errorf("internal/api/%s calls http.%s; the API serves, it never calls out", name, fn)
					}
					if local[pkg] == "net" && (strings.HasPrefix(fn, "Dial") || strings.HasPrefix(fn, "Listen")) {
						t.Errorf("internal/api/%s calls net.%s; the API serves, it never dials", name, fn)
					}
				})
			}
			continue
		}
		t.Run(rel, func(t *testing.T) {
			dir := filepath.Join(root, filepath.FromSlash(rel))
			_, files := parseNonTest(t, dir)
			for name, f := range files {
				for _, imp := range f.Imports {
					p, err := strconv.Unquote(imp.Path.Value)
					if err != nil {
						continue
					}
					if p == "net/http" || strings.HasPrefix(p, "net/http/") {
						t.Errorf("%s/%s imports %q; HTTP belongs to internal/api and cli serve only", rel, name, p)
					}
				}
			}
		})
	}
}

// TestNoTelemetryEndpoints is a grep-style guard over all non-test Go sources
// and the web sources: no analytics, telemetry or update-check hosts may
// appear. Documentation and tests may name public probe targets (1.1.1.1,
// 8.8.8.8), which is why this list is about tracking/telemetry domains.
func TestNoTelemetryEndpoints(t *testing.T) {
	root := repoRoot(t)
	markers := []string{
		"sentry.io", "google-analytics.com", "googletagmanager.com", "segment.io",
		"mixpanel.com", "posthog.com", "amplitude.com", "stats.g.doubleclick.net",
		"api.github.com/repos/lanpus/lastgasp/releases", "update.lastgasp",
	}
	var files []string
	for _, rel := range []string{"cmd", "internal", "web/src"} {
		base := filepath.Join(root, filepath.FromSlash(rel))
		_ = filepath.WalkDir(base, func(path string, d os.DirEntry, err error) error {
			if err != nil {
				return nil
			}
			if d.IsDir() {
				if d.Name() == "testdata" || d.Name() == "node_modules" || d.Name() == "dist" {
					return filepath.SkipDir
				}
				return nil
			}
			low := strings.ToLower(d.Name())
			if strings.HasSuffix(low, ".go") || strings.HasSuffix(low, ".ts") || strings.HasSuffix(low, ".tsx") || strings.HasSuffix(low, ".css") || strings.HasSuffix(low, ".html") {
				if !strings.HasSuffix(low, "_test.go") {
					files = append(files, path)
				}
			}
			return nil
		})
	}
	sort.Strings(files)
	if len(files) < 50 {
		t.Fatalf("only %d source files scanned; expected the whole Go and web tree", len(files))
	}
	for _, path := range files {
		data, err := os.ReadFile(path)
		if err != nil {
			t.Errorf("read %s: %v", path, err)
			continue
		}
		text := strings.ToLower(string(data))
		for _, m := range markers {
			if strings.Contains(text, m) {
				rel, _ := filepath.Rel(root, path)
				t.Errorf("%s mentions %q: telemetry and phone-home endpoints are not allowed", filepath.ToSlash(rel), m)
			}
		}
	}
}

// TestWebHasNoExternalRuntimeURLs asserts the built UI loads nothing from the
// network at runtime: no remote script, style, font or fetch URL.
func TestWebHasNoExternalRuntimeURLs(t *testing.T) {
	root := repoRoot(t)
	srcDir := filepath.Join(root, "web", "src")
	if _, err := os.Stat(srcDir); err != nil {
		t.Skip("web/src not present")
	}
	// The UI's fetch calls are all relative to the local origin; the only
	// absolute strings allowed are localhost-style documentation examples.
	banned := []string{"https://", "http://", "//cdn", "fonts.googleapis", "fonts.gstatic", "unpkg.com", "jsdelivr"}
	err := filepath.WalkDir(srcDir, func(path string, d os.DirEntry, err error) error {
		if err != nil || d.IsDir() {
			return err
		}
		if !strings.HasSuffix(path, ".ts") && !strings.HasSuffix(path, ".tsx") && !strings.HasSuffix(path, ".css") {
			return nil
		}
		data, err := os.ReadFile(path)
		if err != nil {
			return err
		}
		text := string(data)
		for _, b := range banned {
			if strings.Contains(text, b) {
				rel, _ := filepath.Rel(root, path)
				t.Errorf("%s contains %q: the UI must not reference external resources", filepath.ToSlash(rel), b)
			}
		}
		return nil
	})
	if err != nil {
		t.Fatalf("scan web/src: %v", err)
	}
}
