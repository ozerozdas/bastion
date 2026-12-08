package opengrep

import (
	"context"
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/ozerozdas/bastion/internal/findings"
	"github.com/ozerozdas/bastion/internal/scanners"
	"github.com/ozerozdas/bastion/internal/sources"
	"github.com/ozerozdas/bastion/internal/testutil"
)

// goldenAsset is the asset the golden fixture was produced for.
func goldenAsset() findings.Asset {
	return findings.Asset{
		ID:          1,
		Kind:        findings.AssetKindPath,
		DisplayName: "fixture",
		Ref:         "/repo",
	}
}

func TestNormalizeGolden(t *testing.T) {
	input, err := os.ReadFile(filepath.Join("testdata", "opengrep", "input.json"))
	if err != nil {
		t.Fatalf("read input: %v", err)
	}

	raw := &scanners.RawResult{
		Scanner:      Name,
		Version:      Version,
		WorkspaceDir: "/repo",
		Raw:          input,
	}
	fs, pkgs, err := NewScanner(nil).Normalize(raw, goldenAsset())
	if err != nil {
		t.Fatalf("Normalize: %v", err)
	}

	testutil.AssertJSON(t, filepath.Join("testdata", "opengrep", "expected.json"), struct {
		Findings []findings.Finding `json:"findings"`
		Packages []findings.Package `json:"packages"`
	}{Findings: fs, Packages: pkgs})

	if len(raw.Warnings) != 1 || !strings.Contains(raw.Warnings[0], "skipped 1 result") {
		t.Fatalf("warnings = %v, want one skipped-result warning", raw.Warnings)
	}
}

func TestFingerprintStableAcrossLineShift(t *testing.T) {
	const first = `{"results":[{"check_id":"rules.python.eval","path":"/repo/app.py",
		"start":{"line":4},"extra":{"message":"eval","severity":"WARNING","lines":"return eval(x)"}}]}`
	const shifted = `{"results":[{"check_id":"rules.python.eval","path":"/repo/app.py",
		"start":{"line":40},"extra":{"message":"eval","severity":"WARNING","lines":"  return   eval(x) "}}]}`
	const changed = `{"results":[{"check_id":"rules.python.eval","path":"/repo/app.py",
		"start":{"line":4},"extra":{"message":"eval","severity":"WARNING","lines":"return eval(y)"}}]}`

	fingerprintOf := func(document string) string {
		t.Helper()
		fs, _, err := parse([]byte(document), "/repo", goldenAsset())
		if err != nil {
			t.Fatalf("parse: %v", err)
		}
		if len(fs) != 1 {
			t.Fatalf("findings = %d, want 1", len(fs))
		}
		return fs[0].Fingerprint
	}

	if got, want := fingerprintOf(shifted), fingerprintOf(first); got != want {
		t.Errorf("fingerprint changed after a line shift: %s != %s", got, want)
	}
	if got, want := fingerprintOf(changed), fingerprintOf(first); got == want {
		t.Errorf("fingerprint did not change with the matched snippet: %s", got)
	}
}

func TestTitleIsTruncated(t *testing.T) {
	message := strings.Repeat("a", 500)
	document := fmt.Sprintf(`{"results":[{"check_id":"rules.python.eval","path":"/repo/app.py",
		"start":{"line":1},"extra":{"message":%q,"severity":"WARNING","lines":"eval(x)"}}]}`, message)
	fs, _, err := parse([]byte(document), "/repo", goldenAsset())
	if err != nil {
		t.Fatalf("parse: %v", err)
	}
	if len(fs) != 1 {
		t.Fatalf("findings = %d, want 1", len(fs))
	}
	runes := []rune(fs[0].Title)
	if len(runes) != maxTitleRunes+1 || !strings.HasSuffix(fs[0].Title, "…") {
		t.Fatalf("title length = %d, want %d plus an ellipsis", len(runes), maxTitleRunes+1)
	}
}

func TestParseCWE(t *testing.T) {
	tests := []struct {
		name     string
		metadata string
		want     []string
	}{
		{
			name:     "one string with its title",
			metadata: `"cwe": "CWE-79: Improper Neutralization of Input During Web Page Generation"`,
			want:     []string{"CWE-79"},
		},
		{
			name:     "a list of strings",
			metadata: `"cwe": ["CWE-89: Improper Neutralization of Special Elements", "CWE-20: Improper Input Validation"]`,
			want:     []string{"CWE-20", "CWE-89"},
		},
		{
			name:     "no cwe metadata",
			metadata: `"category": "security"`,
			want:     nil,
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			document := fmt.Sprintf(`{"results":[{"check_id":"rules.python.eval","path":"/repo/app.py",
				"start":{"line":1},"extra":{"message":"eval","severity":"WARNING","lines":"eval(x)",
				"metadata":{%s}}}]}`, tt.metadata)
			fs, _, err := parse([]byte(document), "/repo", goldenAsset())
			if err != nil {
				t.Fatalf("parse: %v", err)
			}
			if len(fs) != 1 {
				t.Fatalf("findings = %d, want 1", len(fs))
			}
			if !slices.Equal(fs[0].CWE, tt.want) {
				t.Fatalf("cwe = %v, want %v", fs[0].CWE, tt.want)
			}
		})
	}
}

func TestParseSkipsEscapingPaths(t *testing.T) {
	document := `{"results":[
		{"check_id":"rules.a","path":"/repo/../outside.py","start":{"line":1},"extra":{"severity":"ERROR"}},
		{"check_id":"rules.b","path":"/etc/passwd","start":{"line":1},"extra":{"severity":"ERROR"}},
		{"check_id":"rules.c","path":"/repo/inside.py","start":{"line":1},"extra":{"severity":"ERROR"}}
	]}`
	fs, warnings, err := parse([]byte(document), "/repo", goldenAsset())
	if err != nil {
		t.Fatalf("parse: %v", err)
	}
	if len(fs) != 1 || fs[0].Location != "inside.py:1" {
		t.Fatalf("findings = %+v, want only inside.py:1", fs)
	}
	if len(warnings) != 1 || !strings.Contains(warnings[0], "skipped 2 result") {
		t.Fatalf("warnings = %v, want two skipped results", warnings)
	}
}

func TestParseSeverity(t *testing.T) {
	tests := map[string]findings.Severity{
		"ERROR":    findings.SeverityHigh,
		"error":    findings.SeverityHigh,
		"WARNING":  findings.SeverityMedium,
		"INFO":     findings.SeverityLow,
		"CRITICAL": findings.SeverityUnknown,
		"":         findings.SeverityUnknown,
	}
	for input, want := range tests {
		if got := severityFromString(input); got != want {
			t.Errorf("severityFromString(%q) = %q, want %q", input, got, want)
		}
	}
}

func TestNormalizeEmptyRawWithWarning(t *testing.T) {
	fs, pkgs, err := NewScanner(nil).Normalize(&scanners.RawResult{
		Scanner:  Name,
		Warnings: []string{"opengrep timed out; results are partial"},
	}, goldenAsset())
	if err != nil {
		t.Fatalf("Normalize: %v", err)
	}
	if len(fs) != 0 || len(pkgs) != 0 {
		t.Fatalf("findings = %v, packages = %v, want none", fs, pkgs)
	}
}

func TestNormalizeRejectsMalformedJSON(t *testing.T) {
	_, _, err := NewScanner(nil).Normalize(&scanners.RawResult{
		Scanner:      Name,
		WorkspaceDir: "/repo",
		Raw:          []byte("{not json"),
	}, goldenAsset())
	if err == nil {
		t.Fatal("Normalize accepted malformed JSON")
	}
}

func TestChildEnvDropsSecrets(t *testing.T) {
	env := childEnv([]string{
		"PATH=/usr/bin",
		"HOME=/home/user",
		"TMPDIR=/tmp",
		"GITHUB_TOKEN=secret",
		"AWS_SECRET_ACCESS_KEY=secret",
		"BASTION_HMAC_KEY=secret",
		"HTTPS_PROXY=http://proxy",
	})
	joined := strings.Join(env, "\n")
	for _, allowed := range []string{"PATH=/usr/bin", "HOME=/home/user", "TMPDIR=/tmp"} {
		if !strings.Contains(joined, allowed) {
			t.Errorf("environment is missing %q", allowed)
		}
	}
	for _, secret := range []string{"GITHUB_TOKEN", "AWS_SECRET_ACCESS_KEY", "BASTION_HMAC_KEY", "HTTPS_PROXY"} {
		if strings.Contains(joined, secret) {
			t.Errorf("environment leaked %s", secret)
		}
	}
}

// fakeModule stubs the downloaded module for the enabled/disabled tests.
type fakeModule struct {
	enabled      bool
	raw          []byte
	err          error
	packs        []rulePack
	packWarnings []string
	packRaw      []byte
	packErr      error
	timeout      time.Duration
	onRun        func(context.Context) (runOutput, error)
	onPack       func(context.Context, string) (runOutput, error)
}

func (f *fakeModule) Enabled() bool { return f.enabled }
func (f *fakeModule) Status() Status {
	return Status{Enabled: f.enabled, State: StateInstalled, Version: Version}
}
func (f *fakeModule) EnsureInstalled(context.Context) error { return f.err }
func (f *fakeModule) scanTimeout() time.Duration            { return f.timeout }
func (f *fakeModule) run(ctx context.Context, _ string) (runOutput, error) {
	if f.onRun != nil {
		return f.onRun(ctx)
	}
	return runOutput{stdout: f.raw}, nil
}
func (f *fakeModule) runPack(ctx context.Context, _, packDir string) (runOutput, error) {
	if f.onPack != nil {
		return f.onPack(ctx, packDir)
	}
	return runOutput{stdout: f.packRaw}, f.packErr
}
func (f *fakeModule) rulePacks() ([]rulePack, []string) { return f.packs, f.packWarnings }

func TestScannerSupportsOnlyEnabledSourceScans(t *testing.T) {
	document := []byte(`{"results":[{"check_id":"rules.python.eval","path":"/repo/app.py",
		"start":{"line":1},"extra":{"message":"eval","severity":"WARNING","lines":"eval(x)"}}]}`)

	disabled := &Scanner{module: &fakeModule{enabled: false, raw: document}}
	if disabled.Supports(sources.KindRepo) || disabled.Supports(sources.KindPath) {
		t.Fatal("disabled SAST supports source scans")
	}

	enabled := &Scanner{module: &fakeModule{enabled: true, raw: document}}
	if !enabled.Supports(sources.KindRepo) || !enabled.Supports(sources.KindPath) {
		t.Fatal("enabled SAST does not support source scans")
	}
	if enabled.Supports(sources.KindImage) {
		t.Fatal("SAST supports image scans")
	}
}

func TestEnabledScanIncludesSASTFindings(t *testing.T) {
	document := []byte(`{"results":[{"check_id":"rules.python.eval","path":"/repo/app.py",
		"start":{"line":1},"extra":{"message":"eval","severity":"WARNING","lines":"eval(x)"}}]}`)
	scanner := &Scanner{module: &fakeModule{enabled: true, raw: document}}

	raw, err := scanner.Scan(t.Context(), &sources.Workspace{Dir: "/repo"}, scanners.Options{})
	if err != nil {
		t.Fatalf("Scan: %v", err)
	}
	fs, _, err := scanner.Normalize(raw, goldenAsset())
	if err != nil {
		t.Fatalf("Normalize: %v", err)
	}
	if len(fs) != 1 || fs[0].Type != findings.TypeSAST {
		t.Fatalf("findings = %+v, want one sast finding", fs)
	}
}

func TestDisabledScanExcludesSASTFindings(t *testing.T) {
	scanner := &Scanner{module: &fakeModule{enabled: false}}
	if scanner.Supports(sources.KindRepo) {
		t.Fatal("disabled SAST was included in a repository scan")
	}
}

func TestNormalizeRulePackGolden(t *testing.T) {
	input, err := os.ReadFile(filepath.Join("testdata", "opengrep", "pack.json"))
	if err != nil {
		t.Fatalf("read input: %v", err)
	}

	raw := &scanners.RawResult{
		Scanner:      Name,
		Version:      Version,
		WorkspaceDir: "/repo",
		Raw:          input,
	}
	fs, pkgs, err := NewScanner(nil).Normalize(raw, goldenAsset())
	if err != nil {
		t.Fatalf("Normalize: %v", err)
	}

	testutil.AssertJSON(t, filepath.Join("testdata", "opengrep", "expected_pack.json"), struct {
		Findings []findings.Finding `json:"findings"`
		Packages []findings.Package `json:"packages"`
	}{Findings: fs, Packages: pkgs})

	var pack findings.Finding
	for _, f := range fs {
		if f.RulePack != "" {
			pack = f
		}
	}
	if pack.RulePack != "custom" {
		t.Fatalf("rule pack = %q, want custom (findings %+v)", pack.RulePack, fs)
	}
	if pack.RuleID != "bastion.custom.no-eval" {
		t.Fatalf("rule id = %q, want the pack's own id", pack.RuleID)
	}
	if pack.Scanner != Name || pack.Type != findings.TypeSAST {
		t.Fatalf("pack finding scanner/type = %q/%q, want opengrep/sast", pack.Scanner, pack.Type)
	}
}

func TestRulePacksDiscovery(t *testing.T) {
	service := New(Config{DataDir: filepath.Join("testdata")})
	packs, warnings := service.rulePacks()
	if len(warnings) != 0 {
		t.Fatalf("warnings = %v, want none", warnings)
	}
	if len(packs) != 1 || packs[0].name != "custom" {
		t.Fatalf("packs = %+v, want one custom pack", packs)
	}
	if !slices.Contains(packs[0].ids, "bastion.custom.no-eval") {
		t.Fatalf("pack ids = %v, want bastion.custom.no-eval", packs[0].ids)
	}
}

func TestRulePackDiscoverySkipsInvalidPacks(t *testing.T) {
	root := t.TempDir()
	writePack := func(name, file, body string) {
		t.Helper()
		dir := filepath.Join(root, packsDirName, name)
		if err := os.MkdirAll(dir, 0o700); err != nil {
			t.Fatalf("create pack: %v", err)
		}
		if err := os.WriteFile(filepath.Join(dir, file), []byte(body), 0o600); err != nil {
			t.Fatalf("write rule: %v", err)
		}
	}
	writePack("good", "rules.yaml", "rules:\n  - id: good.rule\n    message: ok\n    severity: WARNING\n    languages: [go]\n    pattern: foo()\n")
	writePack("no-message", "rules.yaml", "rules:\n  - id: bad.rule\n    severity: WARNING\n    languages: [go]\n    pattern: foo()\n")
	writePack("Bad Name", "rules.yml", "rules: []\n")

	packs, warnings := New(Config{DataDir: root}).rulePacks()
	if len(packs) != 1 || packs[0].name != "good" {
		t.Fatalf("packs = %+v, want only good", packs)
	}
	joined := strings.Join(warnings, "\n")
	for _, want := range []string{`"no-message"`, "rules.yaml", "has no message", `"Bad Name"`} {
		if !strings.Contains(joined, want) {
			t.Errorf("warnings = %v, want %q", warnings, want)
		}
	}
}

// TestRulePackDiscoverySkipsRegoOnlyPack pins the shared <data>/rules
// directory: a pack of Trivy .rego checks is left to Trivy without a warning,
// while a directory with neither kind is still reported.
func TestRulePackDiscoverySkipsRegoOnlyPack(t *testing.T) {
	root := t.TempDir()
	regoPack := filepath.Join(root, packsDirName, "trivypack")
	if err := os.MkdirAll(regoPack, 0o700); err != nil {
		t.Fatalf("create pack: %v", err)
	}
	if err := os.WriteFile(filepath.Join(regoPack, "check.rego"), []byte("package user.trivypack\n"), 0o600); err != nil {
		t.Fatalf("write rego: %v", err)
	}
	if err := os.MkdirAll(filepath.Join(root, packsDirName, "empty"), 0o700); err != nil {
		t.Fatalf("create empty pack: %v", err)
	}

	packs, warnings := New(Config{DataDir: root}).rulePacks()
	if len(packs) != 0 {
		t.Fatalf("packs = %+v, want none", packs)
	}
	joined := strings.Join(warnings, "\n")
	if strings.Contains(joined, "trivypack") {
		t.Fatalf("a .rego-only pack must be skipped silently, warnings = %v", warnings)
	}
	for _, want := range []string{`"empty"`, "no .yaml or .yml rule files"} {
		if !strings.Contains(joined, want) {
			t.Errorf("warnings = %v, want %q", warnings, want)
		}
	}
}

func TestScanAttributesPackResults(t *testing.T) {
	service := New(Config{DataDir: "testdata"})
	packs, warnings := service.rulePacks()
	if len(warnings) != 0 || len(packs) != 1 {
		t.Fatalf("packs = %+v, warnings = %v", packs, warnings)
	}
	module := &fakeModule{
		enabled: true,
		raw: []byte(`{"results":[{"check_id":"rules.python.eval","path":"/repo/app.py",
			"start":{"line":4},"extra":{"message":"bundled","severity":"WARNING","lines":"eval(x)"}}]}`),
		packs: packs,
		packRaw: []byte(`{"results":[{"check_id":"testdata/rules/custom.bastion.custom.no-eval","path":"/repo/app.py",
			"start":{"line":2},"extra":{"message":"pack","severity":"ERROR","lines":"eval(y)"}}]}`),
	}
	scanner := &Scanner{module: module, force: true}
	raw, err := scanner.Scan(t.Context(), &sources.Workspace{Dir: "/repo"}, scanners.Options{})
	if err != nil {
		t.Fatalf("Scan: %v", err)
	}
	fs, _, err := scanner.Normalize(raw, goldenAsset())
	if err != nil {
		t.Fatalf("Normalize: %v", err)
	}
	if len(fs) != 2 {
		t.Fatalf("findings = %d, want 2: %+v", len(fs), fs)
	}
	byRule := make(map[string]findings.Finding, len(fs))
	for _, f := range fs {
		byRule[f.RuleID] = f
	}
	bundled, ok := byRule["python.eval"]
	if !ok || bundled.RulePack != "" {
		t.Fatalf("bundled finding = %+v, want no rule pack", bundled)
	}
	packFinding, ok := byRule["bastion.custom.no-eval"]
	if !ok {
		t.Fatalf("pack finding missing: %+v", fs)
	}
	if packFinding.RulePack != "custom" || packFinding.Scanner != Name {
		t.Fatalf("pack finding = %+v, want rule pack custom and scanner opengrep", packFinding)
	}
}

func TestScanKeepsBundledResultsWhenPackFails(t *testing.T) {
	module := &fakeModule{
		enabled: true,
		raw: []byte(`{"results":[{"check_id":"rules.python.eval","path":"/repo/app.py",
			"start":{"line":4},"extra":{"message":"bundled","severity":"WARNING","lines":"eval(x)"}}]}`),
		packs:        []rulePack{{name: "broken", dir: "/packs/broken"}},
		packWarnings: []string{`opengrep: skipping rule pack "invalid": rules.yaml: rule "x" has no message`},
		packErr:      fmt.Errorf("exit status 2"),
	}
	scanner := &Scanner{module: module, force: true}
	raw, err := scanner.Scan(t.Context(), &sources.Workspace{Dir: "/repo"}, scanners.Options{})
	if err != nil {
		t.Fatalf("Scan: %v", err)
	}
	fs, _, err := scanner.Normalize(raw, goldenAsset())
	if err != nil {
		t.Fatalf("Normalize: %v", err)
	}
	if len(fs) != 1 || fs[0].RuleID != "python.eval" {
		t.Fatalf("findings = %+v, want the bundled finding", fs)
	}
	joined := strings.Join(raw.Warnings, "\n")
	for _, want := range []string{`"invalid"`, "has no message", `"broken"`} {
		if !strings.Contains(joined, want) {
			t.Errorf("warnings = %v, want %q", raw.Warnings, want)
		}
	}
}

func TestScanSharesOneDeadlineAcrossInvocations(t *testing.T) {
	var deadlines []time.Time
	var packsRun []string
	recordDeadline := func(ctx context.Context) time.Time {
		t.Helper()
		deadline, ok := ctx.Deadline()
		if !ok {
			t.Fatal("scan context has no deadline")
		}
		return deadline
	}
	module := &fakeModule{
		enabled: true,
		timeout: 50 * time.Millisecond,
		packs: []rulePack{
			{name: "a", dir: "/packs/a"},
			{name: "b", dir: "/packs/b"},
		},
		onRun: func(ctx context.Context) (runOutput, error) {
			deadlines = append(deadlines, recordDeadline(ctx))
			return runOutput{stdout: []byte(`{"results":[]}`)}, nil
		},
		onPack: func(ctx context.Context, dir string) (runOutput, error) {
			deadlines = append(deadlines, recordDeadline(ctx))
			packsRun = append(packsRun, dir)
			// A real invocation is killed at the shared deadline; waiting it
			// out here proves the fake sees the same one.
			<-ctx.Done()
			return runOutput{timedOut: true}, nil
		},
	}
	scanner := &Scanner{module: module, force: true}
	raw, err := scanner.Scan(t.Context(), &sources.Workspace{Dir: "/repo"}, scanners.Options{})
	if err != nil {
		t.Fatalf("Scan: %v", err)
	}
	if len(deadlines) != 2 {
		t.Fatalf("invocations = %d, want the bundled run and one pack", len(deadlines))
	}
	if !deadlines[0].Equal(deadlines[1]) {
		t.Errorf("deadlines differ: %s vs %s; the scan shares one budget", deadlines[0], deadlines[1])
	}
	if len(packsRun) != 1 {
		t.Errorf("packs run = %v, want the deadline to stop after the first", packsRun)
	}
	if !strings.Contains(strings.Join(raw.Warnings, "\n"), "the scan deadline passed before every rule pack ran") {
		t.Errorf("warnings = %v, want the shared-deadline warning", raw.Warnings)
	}
	if len(raw.Raw) == 0 {
		t.Error("the bundled report was dropped")
	}
}

func TestCanonicalPackRuleIDUsesLongestSuffix(t *testing.T) {
	ids := []string{"foo", "bar.foo"}
	tests := []struct {
		checkID string
		ids     []string
		want    string
	}{
		{checkID: "foo", ids: ids, want: "foo"},
		{checkID: "bar.foo", ids: ids, want: "bar.foo"},
		{checkID: "rules.bar.foo", ids: ids, want: "bar.foo"},
		{checkID: "x.bar.foo", ids: ids, want: "bar.foo"},
		{checkID: "dir/foo", ids: ids, want: "foo"},
		// No declared id matches: keep the last dotted segment, never a path.
		{checkID: "../packs/mypack.rule", ids: nil, want: "rule"},
		{checkID: "/abs/path/ruleid", ids: nil, want: "ruleid"},
		{checkID: "", ids: ids, want: ""},
	}
	for _, tt := range tests {
		if got := canonicalPackRuleID(tt.checkID, tt.ids); got != tt.want {
			t.Errorf("canonicalPackRuleID(%q, %v) = %q, want %q", tt.checkID, tt.ids, got, tt.want)
		}
	}
}

func TestParseKeepsPackRuleIDDespiteBundledPrefix(t *testing.T) {
	document := `{"results":[{"check_id":"rules.pack.rule","rule_pack":"custom",
		"path":"/repo/app.py","start":{"line":1},
		"extra":{"message":"m","severity":"WARNING","lines":"eval(x)"}}]}`
	fs, _, err := parse([]byte(document), "/repo", goldenAsset())
	if err != nil {
		t.Fatalf("parse: %v", err)
	}
	if len(fs) != 1 || fs[0].RuleID != "rules.pack.rule" || fs[0].RulePack != "custom" {
		t.Fatalf("findings = %+v, want the pack id untouched", fs)
	}
}

// packRulesFile renders a valid rules document declaring each id.
func packRulesFile(ids ...string) string {
	var b strings.Builder
	b.WriteString("rules:\n")
	for _, id := range ids {
		fmt.Fprintf(&b, "  - id: %s\n    message: test\n    severity: WARNING\n    languages: [go]\n    pattern: foo()\n", id)
	}
	return b.String()
}

func writeTestFile(t *testing.T, path, body string) {
	t.Helper()
	if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
		t.Fatalf("create directory for %s: %v", path, err)
	}
	if err := os.WriteFile(path, []byte(body), 0o600); err != nil {
		t.Fatalf("write %s: %v", path, err)
	}
}

func TestRulePacksSkipRuleIDCollisions(t *testing.T) {
	root := t.TempDir()
	modules := filepath.Join(root, "modules")
	rulesDir := filepath.Join(modules, "opengrep-"+Version, rulesDirName)
	writeTestFile(t, filepath.Join(rulesDir, "go", "eval.yaml"), packRulesFile("bundled.eval"))

	packsRoot := filepath.Join(root, packsDirName)
	writeTestFile(t, filepath.Join(packsRoot, "alpha", "rules.yaml"), packRulesFile("alpha.rule"))
	writeTestFile(t, filepath.Join(packsRoot, "beta", "rules.yaml"), packRulesFile("alpha.rule", "beta.rule"))
	writeTestFile(t, filepath.Join(packsRoot, "gamma", "rules.yaml"), packRulesFile("bundled.eval", "gamma.rule"))
	writeTestFile(t, filepath.Join(packsRoot, "delta", "rules.yaml"), packRulesFile("bundled.eval"))

	packs, warnings := New(Config{DataDir: root, ModulesDir: modules}).rulePacks()
	got := make(map[string][]string, len(packs))
	for _, pack := range packs {
		got[pack.name] = pack.ids
	}
	want := map[string][]string{
		"alpha": {"alpha.rule"},
		"beta":  {"beta.rule"},
		"gamma": {"gamma.rule"},
	}
	if len(got) != len(want) {
		t.Fatalf("packs = %v, want %v", got, want)
	}
	for name, ids := range want {
		if !slices.Equal(got[name], ids) {
			t.Errorf("pack %q ids = %v, want %v", name, got[name], ids)
		}
	}

	joined := strings.Join(warnings, "\n")
	for _, want := range []string{
		`rule pack "beta": skipping rule "alpha.rule"`,
		`already provided by pack "alpha"`,
		`rule pack "gamma": skipping rule "bundled.eval"`,
		`already provided by the bundled rules`,
		`skipping rule pack "delta"`,
	} {
		if !strings.Contains(joined, want) {
			t.Errorf("warnings = %v, want %q", warnings, want)
		}
	}
}

func TestRulePackRejectsSymlinksAndSubdirectories(t *testing.T) {
	root := t.TempDir()
	outside := filepath.Join(root, "outside.yaml")
	writeTestFile(t, outside, packRulesFile("outside.rule"))

	linked := filepath.Join(root, packsDirName, "linked")
	if err := os.MkdirAll(linked, 0o700); err != nil {
		t.Fatalf("create pack: %v", err)
	}
	if err := os.Symlink(outside, filepath.Join(linked, "rules.yaml")); err != nil {
		t.Skipf("symlinks are unavailable: %v", err)
	}

	nested := filepath.Join(root, packsDirName, "nested")
	writeTestFile(t, filepath.Join(nested, "rules.yaml"), packRulesFile("nested.rule"))
	writeTestFile(t, filepath.Join(nested, "sub", "rules.yaml"), packRulesFile("nested.sub"))

	packs, warnings := New(Config{DataDir: root}).rulePacks()
	if len(packs) != 0 {
		t.Fatalf("packs = %+v, want none", packs)
	}
	joined := strings.Join(warnings, "\n")
	for _, want := range []string{`"linked"`, "not a regular file", `"nested"`, "subdirectories are not allowed"} {
		if !strings.Contains(joined, want) {
			t.Errorf("warnings = %v, want %q", warnings, want)
		}
	}
}

func TestRulePackSymlinkedDirectoryIsWarned(t *testing.T) {
	root := t.TempDir()
	realPack := filepath.Join(root, packsDirName, "real")
	writeTestFile(t, filepath.Join(realPack, "rules.yaml"), packRulesFile("real.rule"))
	if err := os.Symlink(realPack, filepath.Join(root, packsDirName, "linked")); err != nil {
		t.Skipf("symlinks are unavailable: %v", err)
	}

	packs, warnings := New(Config{DataDir: root}).rulePacks()
	if len(packs) != 1 || packs[0].name != "real" {
		t.Fatalf("packs = %+v, want only the real pack", packs)
	}
	joined := strings.Join(warnings, "\n")
	if !strings.Contains(joined, `"linked"`) || !strings.Contains(joined, "symlink") {
		t.Errorf("warnings = %v, want a symlink warning for the linked pack", warnings)
	}
}

func TestValidateRuleFileAcceptsFilesInPlaceOfLanguages(t *testing.T) {
	const base = "id: r\nmessage: m\nseverity: WARNING\n"
	tests := []struct {
		name    string
		body    string
		wantErr bool
	}{
		{name: "files instead of languages", body: base + "files: [\"**/*.go\"]\npattern: foo()\n"},
		{name: "pattern-either", body: base + "languages: [go]\npattern-either:\n  - pattern: a()\n"},
		{name: "taint sources and sinks", body: base + "languages: [go]\npattern-sources:\n  - pattern: source()\npattern-sinks:\n  - pattern: sink()\n"},
		{name: "a lone exclusion is not a pattern", body: base + "languages: [go]\npattern-not: bar()\n", wantErr: true},
		{name: "no target selector", body: base + "pattern: foo()\n", wantErr: true},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			_, err := validateRuleFile([]byte(tt.body))
			if tt.wantErr && err == nil {
				t.Fatalf("validateRuleFile accepted %q", tt.body)
			}
			if !tt.wantErr && err != nil {
				t.Fatalf("validateRuleFile rejected %q: %v", tt.body, err)
			}
		})
	}
}
