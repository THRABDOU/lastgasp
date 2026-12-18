package cli

import (
	"bytes"
	"encoding/json"
	"os"
	"path/filepath"
	"regexp"
	"runtime"
	"strings"
	"testing"

	"github.com/lanpus/lastgasp/internal/academy"
	"github.com/lanpus/lastgasp/internal/diagnose"
)

// runCLIIn drives a command with a fixed standard input.
func runCLIIn(stdin string, args ...string) (stdout string, err error) {
	root := NewRoot()
	var out bytes.Buffer
	root.SetOut(&out)
	root.SetErr(&out)
	root.SetIn(strings.NewReader(stdin))
	root.SetArgs(args)
	err = root.Execute()
	return out.String(), err
}

// --- lab -------------------------------------------------------------------------

func TestLabList(t *testing.T) {
	out, err := runCLI("lab", "--list")
	if err != nil {
		t.Fatalf("lab --list failed: %v\n%s", err, out)
	}
	for _, s := range academy.All() {
		if !strings.Contains(out, s.ID) || !strings.Contains(out, s.Title) {
			t.Errorf("lab --list does not mention %s (%s):\n%s", s.ID, s.Title, out)
		}
	}
	if !strings.Contains(out, "ID") || !strings.Contains(out, "TITLE") {
		t.Errorf("lab --list has no table header:\n%s", out)
	}
}

func TestLabListJSON(t *testing.T) {
	out, err := runCLI("lab", "--list", "--json")
	if err != nil {
		t.Fatalf("lab --list --json failed: %v", err)
	}
	var doc struct {
		Schema    string `json:"schema"`
		Scenarios []struct {
			ID    string `json:"id"`
			Title string `json:"title"`
			Layer string `json:"layer"`
		} `json:"scenarios"`
	}
	if err := json.Unmarshal([]byte(out), &doc); err != nil {
		t.Fatalf("lab --list --json is not JSON: %v\n%s", err, out)
	}
	if doc.Schema != academy.Schema {
		t.Errorf("schema = %q, want %q", doc.Schema, academy.Schema)
	}
	all := academy.All()
	if len(doc.Scenarios) != len(all) {
		t.Fatalf("scenarios in JSON = %d, want %d", len(doc.Scenarios), len(all))
	}
	for i, s := range doc.Scenarios {
		if s.ID != all[i].ID || s.Title != all[i].Title || s.Layer != all[i].Layer {
			t.Errorf("scenario %d = %+v, want %s / %s / %s", i, s, all[i].ID, all[i].Title, all[i].Layer)
		}
	}
}

func TestLabListRejectsExtraArgs(t *testing.T) {
	if _, err := runCLI("lab", "--list", "rogue-dhcp"); exitCodeOf(t, err) != ExitUsage {
		t.Errorf("lab --list with a scenario: exit %d, want %d", exitCodeOf(t, err), ExitUsage)
	}
	if _, err := runCLI("lab", "--list", "--answer", "1"); exitCodeOf(t, err) != ExitUsage {
		t.Errorf("lab --list --answer: exit %d, want %d", exitCodeOf(t, err), ExitUsage)
	}
}

type labResultJSON struct {
	Schema   string `json:"schema"`
	Scenario struct {
		ID    string `json:"id"`
		Title string `json:"title"`
		Layer string `json:"layer"`
	} `json:"scenario"`
	Question    string           `json:"question"`
	Choices     []string         `json:"choices"`
	Given       int              `json:"given"`
	Correct     bool             `json:"correct"`
	Answer      int              `json:"answer"`
	Explanation string           `json:"explanation"`
	NextStep    string           `json:"next_step"`
	Verdict     diagnose.Verdict `json:"verdict"`
}

func TestLabJSONEachScenario(t *testing.T) {
	wantBroken := map[string]string{
		"rogue-dhcp":         "address",
		"flapping-link":      "link",
		"upstream-blackhole": "internet",
		"dead-resolver":      "dns",
		"dns-hijack":         "dns",
	}
	for _, s := range academy.All() {
		correctNumber := s.Answer + 1
		out, err := runCLI("lab", s.ID, "--answer", itoa(correctNumber), "--json")
		if err != nil {
			t.Errorf("%s correct answer: %v (exit %d)\n%s", s.ID, err, exitCodeOf(t, err), out)
			continue
		}
		var r labResultJSON
		if err := json.Unmarshal([]byte(out), &r); err != nil {
			t.Errorf("%s: output is not JSON: %v\n%s", s.ID, err, out)
			continue
		}
		if r.Schema != academy.Schema {
			t.Errorf("%s: schema = %q", s.ID, r.Schema)
		}
		if r.Scenario.ID != s.ID || r.Scenario.Title != s.Title || r.Scenario.Layer != s.Layer {
			t.Errorf("%s: scenario = %+v", s.ID, r.Scenario)
		}
		if r.Question != s.Question {
			t.Errorf("%s: question = %q", s.ID, r.Question)
		}
		if len(r.Choices) != len(s.Choices) {
			t.Fatalf("%s: choices = %d, want %d", s.ID, len(r.Choices), len(s.Choices))
		}
		for i, c := range s.Choices {
			if r.Choices[i] != c.Text {
				t.Errorf("%s: choice %d = %q, want %q", s.ID, i, r.Choices[i], c.Text)
			}
		}
		if !r.Correct || r.Given != correctNumber || r.Answer != correctNumber {
			t.Errorf("%s: correct=%v given=%d answer=%d, want true/%d/%d", s.ID, r.Correct, r.Given, r.Answer, correctNumber, correctNumber)
		}
		if r.Explanation != s.Explanation || r.NextStep != s.NextStep {
			t.Errorf("%s: explanation/next_step were not carried through", s.ID)
		}
		if r.Verdict.BrokenLayer != wantBroken[s.ID] {
			t.Errorf("%s: verdict broken_layer = %q, want %q", s.ID, r.Verdict.BrokenLayer, wantBroken[s.ID])
		}
		if r.Verdict.Status != diagnose.StatusBroken {
			t.Errorf("%s: verdict status = %q, want broken", s.ID, r.Verdict.Status)
		}
		if r.Verdict.Verdict == "" || r.Verdict.NextStep == "" || len(r.Verdict.Evidence) == 0 {
			t.Errorf("%s: verdict is missing text/next_step/evidence: %+v", s.ID, r.Verdict)
		}

		// Same scenario by its 1-based number gives the same result.
		n := indexOfScenario(s.ID) + 1
		outNum, err := runCLI("lab", itoa(n), "--answer", itoa(correctNumber), "--json")
		if err != nil {
			t.Errorf("%s by number %d: exit %d: %v", s.ID, n, exitCodeOf(t, err), err)
		} else {
			var rn labResultJSON
			if err := json.Unmarshal([]byte(outNum), &rn); err == nil && rn.Scenario.ID != s.ID {
				t.Errorf("scenario number %d resolved to %q, want %q", n, rn.Scenario.ID, s.ID)
			}
		}

		// A wrong answer is exit 1 and correct:false, with the right answer revealed.
		wrong := correctNumber%len(s.Choices) + 1
		out, err = runCLI("lab", s.ID, "--answer", itoa(wrong), "--json")
		if exitCodeOf(t, err) != ExitDegraded {
			t.Errorf("%s wrong answer: exit %d, want %d", s.ID, exitCodeOf(t, err), ExitDegraded)
		}
		var rw labResultJSON
		if err := json.Unmarshal([]byte(out), &rw); err != nil {
			t.Errorf("%s wrong answer output is not JSON: %v\n%s", s.ID, err, out)
		} else if rw.Correct || rw.Given != wrong || rw.Answer != correctNumber {
			t.Errorf("%s wrong result: correct=%v given=%d answer=%d, want false/%d/%d", s.ID, rw.Correct, rw.Given, rw.Answer, wrong, correctNumber)
		}
	}
}

func TestLabInteractive(t *testing.T) {
	s, _ := academy.ByID("dead-resolver")
	correct := itoa(s.Answer + 1)

	// No argument: scenario chosen by id from stdin, then the answer.
	out, err := runCLIIn("dead-resolver\n"+correct+"\n", "lab")
	if err != nil {
		t.Fatalf("interactive lab failed: %v\n%s", err, out)
	}
	if !strings.Contains(out, "scenario>") || !strings.Contains(out, "answer>") {
		t.Errorf("interactive prompts missing:\n%s", out)
	}
	if !strings.Contains(out, "Correct.") {
		t.Errorf("interactive correct answer not confirmed:\n%s", out)
	}
	// The question and choices must be printed BEFORE the result is revealed.
	q := strings.Index(out, s.Question)
	a := strings.Index(out, "Correct.")
	if q < 0 || a < 0 || q > a {
		t.Errorf("question (%d) not shown before the answer (%d):\n%s", q, a, out)
	}
	for i, c := range s.Choices {
		if !strings.Contains(out, itoa(i+1)+") "+c.Text) {
			t.Errorf("choice %d not printed:\n%s", i+1, out)
		}
		if idx := strings.Index(out, itoa(i+1)+") "+c.Text); idx > a {
			t.Errorf("choice %d printed after the result\n%s", i+1, out)
		}
	}
	if !strings.Contains(out, "Verdict: broken") || !strings.Contains(out, "broken layer: dns") {
		t.Errorf("interactive verdict not rendered:\n%s", out)
	}
	if !strings.Contains(out, "ref: samples:") || !strings.Contains(out, "ruled out: link, address, gateway, internet") {
		t.Errorf("interactive verdict evidence/ruled out missing:\n%s", out)
	}
	if !strings.Contains(out, "03:12:") {
		t.Errorf("interactive evidence timeline missing pinned times:\n%s", out)
	}

	// Scenario by number and a wrong answer: exit 1 with the correct number.
	n := indexOfScenario("upstream-blackhole") + 1
	wrong := "1"
	if wrong == correctFor("upstream-blackhole") {
		wrong = "2"
	}
	out, err = runCLIIn(wrong+"\n", "lab", itoa(n))
	if exitCodeOf(t, err) != ExitDegraded {
		t.Errorf("interactive wrong answer: exit %d, want %d\n%s", exitCodeOf(t, err), ExitDegraded, out)
	}
	wantReveal := "Not quite — the answer is " + correctFor("upstream-blackhole") + "."
	if !strings.Contains(out, wantReveal) {
		t.Errorf("wrong answer does not reveal the right choice %q:\n%s", wantReveal, out)
	}

	// With a scenario argument and no --answer, the answer is read from stdin.
	out, err = runCLIIn(correct+"\n", "lab", "dead-resolver")
	if err != nil || !strings.Contains(out, "Correct.") {
		t.Errorf("scenario argument + stdin answer failed: %v\n%s", err, out)
	}
	if strings.Contains(out, "scenario>") {
		t.Errorf("scenario prompt shown when a scenario was given:\n%s", out)
	}
}

func TestLabUsageErrors(t *testing.T) {
	cases := []struct {
		name  string
		stdin string
		args  []string
	}{
		{"unknown id", "", []string{"lab", "no-such-thing", "--answer", "1"}},
		{"unknown id json", "", []string{"lab", "no-such-thing", "--json", "--answer", "1"}},
		{"scenario number out of range", "", []string{"lab", "6", "--answer", "1"}},
		{"scenario number zero", "", []string{"lab", "0", "--answer", "1"}},
		{"answer zero", "", []string{"lab", "dead-resolver", "--answer", "0"}},
		{"answer negative", "", []string{"lab", "dead-resolver", "--answer", "-1"}},
		{"answer too large", "", []string{"lab", "dead-resolver", "--answer", "9"}},
		{"json without answer", "", []string{"lab", "dead-resolver", "--json"}},
		{"too many args", "", []string{"lab", "dead-resolver", "extra"}},
		{"empty stdin", "", []string{"lab"}},
		{"unknown scenario on stdin", "bogus\n", []string{"lab"}},
		{"empty scenario on stdin", "\n", []string{"lab"}},
		{"empty answer on stdin", "dead-resolver\n", []string{"lab"}},
		{"non-numeric answer", "dead-resolver\nabc\n", []string{"lab"}},
		{"answer out of range on stdin", "dead-resolver\n99\n", []string{"lab"}},
		{"answer zero on stdin", "dead-resolver\n0\n", []string{"lab"}},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			out, err := runCLIIn(tc.stdin, tc.args...)
			if code := exitCodeOf(t, err); code != ExitUsage {
				t.Errorf("exit = %d, want %d (usage)\n%s", code, ExitUsage, out)
			}
		})
	}
}

func TestLabTextShowsStoryTimelineQuestionAndVerdict(t *testing.T) {
	s, _ := academy.ByID("rogue-dhcp")
	out, err := runCLI("lab", "rogue-dhcp", "--answer", itoa(s.Answer+1))
	if err != nil {
		t.Fatalf("lab rogue-dhcp: %v\n%s", err, out)
	}
	for _, want := range []string{
		s.Title, s.Story, "Evidence:", "link.state", "address.state", "dhcp.nak", "DHCP NAK from server 192.168.1.1",
		"Question: " + s.Question, "1) ", "Correct.", "Why: " + s.Explanation,
		"Verdict: broken (high confidence)", "broken layer: address", "ruled out: link",
		"ref: events:", "ref: samples:",
	} {
		if !strings.Contains(out, want) {
			t.Errorf("lab output does not contain %q:\n%s", want, out)
		}
	}
}

// --- serve UI token helpers -------------------------------------------------------

func itoa(n int) string {
	b, _ := json.Marshal(n)
	return string(b)
}

func indexOfScenario(id string) int {
	for i, s := range academy.All() {
		if s.ID == id {
			return i
		}
	}
	return -1
}

func correctFor(id string) string {
	s, _ := academy.ByID(id)
	return itoa(s.Answer + 1)
}

func TestInstallDryRunCaptureFlag(t *testing.T) {
	out, err := runCLI("install", "--dry-run", "--binary", "/usr/local/bin/lastgasp",
		"--db", "/var/lib/lastgasp/lastgasp.db", "--addr", "127.0.0.1:8787")
	if err != nil {
		t.Fatalf("install --dry-run: %v\n%s", err, out)
	}
	if strings.Contains(out, "--capture") {
		t.Errorf("default install unit passes --capture:\n%s", out)
	}
	if !strings.Contains(out, "AF_PACKET") {
		t.Errorf("unit is missing AF_PACKET even without --capture (capture is opt-in but the family list is static):\n%s", out)
	}
	out, err = runCLI("install", "--dry-run", "--capture", "--binary", "/usr/local/bin/lastgasp",
		"--db", "/var/lib/lastgasp/lastgasp.db", "--addr", "127.0.0.1:8787")
	if err != nil {
		t.Fatalf("install --dry-run --capture: %v\n%s", err, out)
	}
	if !strings.Contains(out, "ExecStart=/usr/local/bin/lastgasp serve --db /var/lib/lastgasp/lastgasp.db --addr 127.0.0.1:8787 --capture\n") {
		t.Errorf("install --capture unit missing --capture:\n%s", out)
	}
}

func TestEnsureUITokenGeneratesPersistsReuses(t *testing.T) {
	dir := t.TempDir()
	db := filepath.Join(dir, "lastgasp.db")
	if got := uiTokenPath(db); got != db+".token" {
		t.Errorf("uiTokenPath = %q, want %q", got, db+".token")
	}

	tok, generated, err := ensureUIToken(db, "")
	if err != nil {
		t.Fatalf("ensureUIToken (generate): %v", err)
	}
	if !generated {
		t.Error("first call did not report a generated token")
	}
	if !regexp.MustCompile(`^[0-9a-f]{64}$`).MatchString(tok) {
		t.Errorf("generated token = %q, want 64 hex chars (32 bytes)", tok)
	}
	data, err := os.ReadFile(uiTokenPath(db))
	if err != nil {
		t.Fatalf("read token file: %v", err)
	}
	if strings.TrimSpace(string(data)) != tok {
		t.Errorf("token file = %q, want %q", strings.TrimSpace(string(data)), tok)
	}
	if runtime.GOOS != "windows" {
		st, err := os.Stat(uiTokenPath(db))
		if err != nil {
			t.Fatal(err)
		}
		if perm := st.Mode().Perm(); perm != 0o600 {
			t.Errorf("token file mode = %o, want 600", perm)
		}
	}

	// A second start reuses the file and does not report a generation.
	tok2, generated2, err := ensureUIToken(db, "")
	if err != nil {
		t.Fatalf("ensureUIToken (reuse): %v", err)
	}
	if tok2 != tok || generated2 {
		t.Errorf("reuse = (%q, generated=%v), want (%q, false)", tok2, generated2, tok)
	}
	// A fresh database gets a different token.
	other := filepath.Join(dir, "other.db")
	tok3, gen3, err := ensureUIToken(other, "")
	if err != nil || !gen3 || tok3 == tok {
		t.Errorf("other db token = (%q, %v, %v), want a different generated token", tok3, gen3, err)
	}

	// An explicit token wins and is persisted, so a reload agrees.
	tok4, gen4, err := ensureUIToken(db, "  explicit-token-value  ")
	if err != nil {
		t.Fatalf("ensureUIToken (explicit): %v", err)
	}
	if tok4 != "explicit-token-value" || gen4 {
		t.Errorf("explicit = (%q, %v), want (explicit-token-value, false)", tok4, gen4)
	}
	tok5, gen5, err := ensureUIToken(db, "")
	if err != nil || tok5 != "explicit-token-value" || gen5 {
		t.Errorf("after explicit: (%q, %v, %v), want the explicit token reused", tok5, gen5, err)
	}

	// An empty explicit value is a clear error, not a silent fallback.
	if _, _, err := ensureUIToken(db, "   "); err == nil {
		t.Error("blank explicit token should be an error")
	}

	// A blank token file is treated as missing and regenerated.
	if err := os.WriteFile(uiTokenPath(db), []byte("  \n"), 0o600); err != nil {
		t.Fatal(err)
	}
	tok6, gen6, err := ensureUIToken(db, "")
	if err != nil || !gen6 || tok6 == "" {
		t.Errorf("blank token file: (%q, %v, %v), want a fresh generated token", tok6, gen6, err)
	}
}

func TestEnsureUITokenTightensExistingPermissions(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("POSIX file modes are not enforced on Windows")
	}
	dir := t.TempDir()
	db := filepath.Join(dir, "tight.db")
	if err := os.WriteFile(uiTokenPath(db), []byte("hand-made-token\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	tok, generated, err := ensureUIToken(db, "")
	if err != nil || tok != "hand-made-token" || generated {
		t.Fatalf("ensureUIToken = (%q, %v, %v), want the hand-made token reused", tok, generated, err)
	}
	st, err := os.Stat(uiTokenPath(db))
	if err != nil {
		t.Fatal(err)
	}
	if perm := st.Mode().Perm(); perm != 0o600 {
		t.Errorf("token file mode = %o, want 600 after reuse", perm)
	}
}
