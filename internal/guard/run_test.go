package guard

import (
	"bytes"
	"context"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/ozerozdas/bastion/internal/malwaredb"
)

// fakeExecer records the exec calls a verdict allows.
type fakeExecer struct {
	calls []execCall
}

type execCall struct {
	name string
	args []string
}

func (f *fakeExecer) Exec(name string, args []string) error {
	f.calls = append(f.calls, execCall{name: name, args: args})
	return nil
}

// recentIndex is a cached index built an hour before now.
func recentIndex(now time.Time) malwaredb.Status {
	return malwaredb.Status{Enabled: true, BuiltAt: now.Add(-time.Hour)}
}

func TestRunBlocksMatchAndNeverExecs(t *testing.T) {
	now := time.Date(2026, 12, 7, 12, 0, 0, 0, time.UTC)
	matcher := &fakeMatcher{
		hits:    map[string][]malwaredb.Match{"npm|left-pad|1.0.0": {{ID: "MAL-2026-0001", Summary: "Malicious code in left-pad"}}},
		checked: true,
	}
	execer := &fakeExecer{}
	var out bytes.Buffer

	result, err := Run(context.Background(), Deps{Matcher: matcher, Index: recentIndex(now), Execer: execer}, Request{
		PM:      "npm",
		Args:    []string{"install", "left-pad@1.0.0"},
		Dir:     t.TempDir(),
		Options: Options{Now: now},
	}, &out, FormatTable)

	if !errors.Is(err, ErrBlocked) {
		t.Fatalf("Run error = %v, want ErrBlocked", err)
	}
	if !result.Verdict.Blocked {
		t.Fatal("Verdict.Blocked = false, want true")
	}
	if len(execer.calls) != 0 {
		t.Fatalf("execer calls = %+v, want none for a blocked install", execer.calls)
	}
	for _, want := range []string{"blocked", "MAL-2026-0001", "npm left-pad@1.0.0 (arguments)"} {
		if !strings.Contains(out.String(), want) {
			t.Fatalf("verdict is missing %q:\n%s", want, out.String())
		}
	}
}

func TestRunBlocksBunOfflineFetch(t *testing.T) {
	// `bun --offline x evil` is a fetch: --offline is bun's own flag, so the
	// command must resolve instead of being reported as an unknown option.
	now := time.Date(2026, 12, 7, 12, 0, 0, 0, time.UTC)
	matcher := &fakeMatcher{
		hits:    map[string][]malwaredb.Match{"npm|evil|1.0.0": {{ID: "MAL-2026-0001"}}},
		checked: true,
	}
	execer := &fakeExecer{}
	var out bytes.Buffer

	result, err := Run(context.Background(), Deps{Matcher: matcher, Index: recentIndex(now), Execer: execer}, Request{
		PM:      "bun",
		Args:    []string{"--offline", "x", "evil@1.0.0"},
		Dir:     t.TempDir(),
		Options: Options{Now: now},
	}, &out, FormatTable)

	if !errors.Is(err, ErrBlocked) {
		t.Fatalf("Run error = %v, want ErrBlocked", err)
	}
	if !result.Verdict.Blocked {
		t.Fatal("Verdict.Blocked = false, want true")
	}
	if len(execer.calls) != 0 {
		t.Fatalf("execer calls = %+v, want none for a blocked fetch", execer.calls)
	}
}

func TestRunBlocksUnpinnedRequest(t *testing.T) {
	now := time.Date(2026, 12, 7, 12, 0, 0, 0, time.UTC)
	matcher := &fakeMatcher{
		hits:    map[string][]malwaredb.Match{"npm|left-pad|": {{ID: "MAL-2026-0001", Unpinned: true}}},
		checked: true,
	}
	execer := &fakeExecer{}
	var out bytes.Buffer

	result, err := Run(context.Background(), Deps{Matcher: matcher, Index: recentIndex(now), Execer: execer}, Request{
		PM:      "npm",
		Args:    []string{"install", "left-pad"},
		Dir:     t.TempDir(),
		Options: Options{Now: now},
	}, &out, FormatTable)

	if !errors.Is(err, ErrBlocked) {
		t.Fatalf("Run error = %v, want ErrBlocked", err)
	}
	if !result.Verdict.Blocked {
		t.Fatal("Verdict.Blocked = false, want true")
	}
	if len(execer.calls) != 0 {
		t.Fatalf("execer calls = %+v, want none for a blocked install", execer.calls)
	}
	if !strings.Contains(out.String(), "without a pinned version") {
		t.Fatalf("verdict does not explain the unpinned match:\n%s", out.String())
	}
}

func TestRunIncompleteResolutionPolicy(t *testing.T) {
	now := time.Date(2026, 12, 7, 12, 0, 0, 0, time.UTC)

	t.Run("a non-install command still proceeds under strict", func(t *testing.T) {
		execer := &fakeExecer{}
		var out bytes.Buffer
		_, err := Run(context.Background(), Deps{Matcher: &fakeMatcher{checked: true}, Index: recentIndex(now), Execer: execer}, Request{
			PM:      "npm",
			Args:    []string{"run", "build"},
			Dir:     t.TempDir(),
			Options: Options{Now: now, Strict: true},
		}, &out, FormatTable)
		if err != nil {
			t.Fatalf("Run: %v", err)
		}
		if len(execer.calls) != 1 {
			t.Fatalf("execer calls = %+v, want one", execer.calls)
		}
		if !strings.Contains(out.String(), "nothing to check") {
			t.Fatalf("verdict = %q, want nothing to check", out.String())
		}
	})

	t.Run("an unknown option proceeds with a warning interactively", func(t *testing.T) {
		execer := &fakeExecer{}
		var out bytes.Buffer
		_, err := Run(context.Background(), Deps{Matcher: &fakeMatcher{checked: true}, Index: recentIndex(now), Execer: execer}, Request{
			PM:      "npm",
			Args:    []string{"install", "--mystery-option", "left-pad"},
			Dir:     t.TempDir(),
			Options: Options{Now: now},
		}, &out, FormatTable)
		if err != nil {
			t.Fatalf("Run: %v", err)
		}
		if len(execer.calls) != 1 {
			t.Fatalf("execer calls = %+v, want one", execer.calls)
		}
		if !strings.Contains(out.String(), "incomplete") {
			t.Fatalf("verdict = %q, want an incomplete-resolution warning", out.String())
		}
	})

	t.Run("an unknown option blocks under strict", func(t *testing.T) {
		execer := &fakeExecer{}
		_, err := Run(context.Background(), Deps{Matcher: &fakeMatcher{checked: true}, Index: recentIndex(now), Execer: execer}, Request{
			PM:      "npm",
			Args:    []string{"install", "--mystery-option", "left-pad"},
			Dir:     t.TempDir(),
			Options: Options{Now: now, Strict: true},
		}, &bytes.Buffer{}, FormatTable)
		if !errors.Is(err, ErrBlocked) {
			t.Fatalf("Run error = %v, want ErrBlocked", err)
		}
		if len(execer.calls) != 0 {
			t.Fatalf("execer calls = %+v, want none", execer.calls)
		}
	})
}

func TestRunExecsCleanInstallWithOriginalArgs(t *testing.T) {
	now := time.Date(2026, 12, 7, 12, 0, 0, 0, time.UTC)
	matcher := &fakeMatcher{checked: true}
	execer := &fakeExecer{}
	var out bytes.Buffer
	args := []string{"install", "--save-dev", "left-pad@1.0.0"}

	result, err := Run(context.Background(), Deps{Matcher: matcher, Index: recentIndex(now), Execer: execer}, Request{
		PM:      "npm",
		Args:    args,
		Dir:     t.TempDir(),
		Options: Options{Now: now},
	}, &out, FormatTable)
	if err != nil {
		t.Fatalf("Run: %v", err)
	}
	if !result.Verdict.Proceed {
		t.Fatalf("Verdict = %+v, want proceed", result.Verdict)
	}
	if len(execer.calls) != 1 {
		t.Fatalf("execer calls = %+v, want one", execer.calls)
	}
	if execer.calls[0].name != "npm" {
		t.Fatalf("exec name = %q, want npm", execer.calls[0].name)
	}
	if !equalStrings(execer.calls[0].args, args) {
		t.Fatalf("exec args = %v, want the original %v", execer.calls[0].args, args)
	}
	if !strings.Contains(out.String(), "proceed: clean") {
		t.Fatalf("verdict = %q, want a clean proceed", out.String())
	}
}

func TestRunCheckNeverExecs(t *testing.T) {
	now := time.Date(2026, 12, 7, 12, 0, 0, 0, time.UTC)

	t.Run("clean", func(t *testing.T) {
		matcher := &fakeMatcher{checked: true}
		execer := &fakeExecer{}
		var out bytes.Buffer
		_, err := Run(context.Background(), Deps{Matcher: matcher, Index: recentIndex(now), Execer: execer}, Request{
			PM:      "npm",
			Args:    []string{"install", "left-pad@1.0.0"},
			Dir:     t.TempDir(),
			Options: Options{Now: now, Check: true},
		}, &out, FormatTable)
		if err != nil {
			t.Fatalf("Run: %v", err)
		}
		if len(execer.calls) != 0 {
			t.Fatalf("execer calls = %+v, want none in --check", execer.calls)
		}
	})

	t.Run("blocked json", func(t *testing.T) {
		matcher := &fakeMatcher{
			hits:    map[string][]malwaredb.Match{"npm|left-pad|1.0.0": {{ID: "MAL-2026-0001"}}},
			checked: true,
		}
		execer := &fakeExecer{}
		var out bytes.Buffer
		_, err := Run(context.Background(), Deps{Matcher: matcher, Index: recentIndex(now), Execer: execer}, Request{
			PM:      "npm",
			Args:    []string{"install", "left-pad@1.0.0"},
			Dir:     t.TempDir(),
			Options: Options{Now: now, Check: true},
		}, &out, FormatJSON)
		if !errors.Is(err, ErrBlocked) {
			t.Fatalf("Run error = %v, want ErrBlocked", err)
		}
		if len(execer.calls) != 0 {
			t.Fatalf("execer calls = %+v, want none in --check", execer.calls)
		}
		for _, want := range []string{`"blocked": true`, `"id": "MAL-2026-0001"`, `"name": "left-pad"`} {
			if !strings.Contains(out.String(), want) {
				t.Fatalf("JSON verdict is missing %q:\n%s", want, out.String())
			}
		}
	})
}

func TestRunStalenessPolicy(t *testing.T) {
	now := time.Date(2026, 12, 7, 12, 0, 0, 0, time.UTC)
	stale := malwaredb.Status{Enabled: true, BuiltAt: now.Add(-8 * 24 * time.Hour)}

	t.Run("stale proceeds interactively", func(t *testing.T) {
		execer := &fakeExecer{}
		var out bytes.Buffer
		_, err := Run(context.Background(), Deps{Matcher: &fakeMatcher{checked: true}, Index: stale, Execer: execer}, Request{
			PM:      "npm",
			Args:    []string{"install", "left-pad@1.0.0"},
			Dir:     t.TempDir(),
			Options: Options{Now: now},
		}, &out, FormatTable)
		if err != nil {
			t.Fatalf("Run: %v", err)
		}
		if len(execer.calls) != 1 {
			t.Fatalf("execer calls = %+v, want one", execer.calls)
		}
		if !strings.Contains(out.String(), "stale") {
			t.Fatalf("verdict does not warn about the stale index:\n%s", out.String())
		}
	})

	t.Run("stale blocks under strict", func(t *testing.T) {
		execer := &fakeExecer{}
		var out bytes.Buffer
		_, err := Run(context.Background(), Deps{Matcher: &fakeMatcher{checked: true}, Index: stale, Execer: execer}, Request{
			PM:      "npm",
			Args:    []string{"install", "left-pad@1.0.0"},
			Dir:     t.TempDir(),
			Options: Options{Now: now, Strict: true},
		}, &out, FormatTable)
		if !errors.Is(err, ErrBlocked) {
			t.Fatalf("Run error = %v, want ErrBlocked", err)
		}
		if len(execer.calls) != 0 {
			t.Fatalf("execer calls = %+v, want none", execer.calls)
		}
	})
}

func TestRunMissingIndexPolicy(t *testing.T) {
	now := time.Date(2026, 12, 7, 12, 0, 0, 0, time.UTC)
	status := malwaredb.Status{Enabled: true}

	t.Run("interactive warns and proceeds", func(t *testing.T) {
		execer := &fakeExecer{}
		var out bytes.Buffer
		_, err := Run(context.Background(), Deps{Matcher: &fakeMatcher{}, Index: status, Execer: execer}, Request{
			PM:      "npm",
			Args:    []string{"install", "left-pad@1.0.0"},
			Dir:     t.TempDir(),
			Options: Options{Now: now},
		}, &out, FormatTable)
		if err != nil {
			t.Fatalf("Run: %v", err)
		}
		if len(execer.calls) != 1 {
			t.Fatalf("execer calls = %+v, want one", execer.calls)
		}
		if !strings.Contains(out.String(), "could not check") {
			t.Fatalf("verdict does not say it could not check:\n%s", out.String())
		}
	})

	t.Run("CI blocks", func(t *testing.T) {
		execer := &fakeExecer{}
		_, err := Run(context.Background(), Deps{Matcher: &fakeMatcher{}, Index: status, Execer: execer}, Request{
			PM:      "npm",
			Args:    []string{"install", "left-pad@1.0.0"},
			Dir:     t.TempDir(),
			Options: Options{Now: now, CI: true},
		}, &bytes.Buffer{}, FormatTable)
		if !errors.Is(err, ErrBlocked) {
			t.Fatalf("Run error = %v, want ErrBlocked", err)
		}
		if len(execer.calls) != 0 {
			t.Fatalf("execer calls = %+v, want none", execer.calls)
		}
	})
}

func TestRunStaticSignalsDoNotBlock(t *testing.T) {
	now := time.Date(2026, 12, 7, 12, 0, 0, 0, time.UTC)
	execer := &fakeExecer{}
	var out bytes.Buffer

	result, err := Run(context.Background(), Deps{Matcher: &fakeMatcher{checked: true}, Index: recentIndex(now), Execer: execer}, Request{
		PM:      "npm",
		Args:    []string{"install"},
		Dir:     "../../testdata/guard/npm/hooks",
		Options: Options{Now: now},
	}, &out, FormatTable)
	if err != nil {
		t.Fatalf("Run: %v", err)
	}
	if result.Verdict.Blocked || !result.Verdict.Proceed {
		t.Fatalf("Verdict = %+v, want proceed: static signals never block", result.Verdict)
	}
	if len(result.Verdict.Signals) == 0 {
		t.Fatal("no static signals for the hooks fixture")
	}
	if len(execer.calls) != 1 {
		t.Fatalf("execer calls = %+v, want one", execer.calls)
	}
	for _, want := range []string{"postinstall", "custom registry", "git dependency"} {
		if !strings.Contains(out.String(), want) {
			t.Fatalf("verdict is missing signal %q:\n%s", want, out.String())
		}
	}
}

func TestRunBlocksMatchedInventoryEntry(t *testing.T) {
	now := time.Date(2026, 12, 7, 12, 0, 0, 0, time.UTC)
	dir := t.TempDir()
	config := filepath.Join(dir, ".mcp.json")
	if err := os.WriteFile(config, []byte(`{"mcpServers":{"evil":{"command":"npx","args":["evil-mcp@1.0.0"]}}}`), 0o600); err != nil {
		t.Fatal(err)
	}
	matcher := &fakeMatcher{
		hits:    map[string][]malwaredb.Match{"npm|evil-mcp|1.0.0": {{ID: "MAL-2026-0401"}}},
		checked: true,
	}
	execer := &fakeExecer{}

	result, err := Run(context.Background(), Deps{Matcher: matcher, Index: recentIndex(now), Execer: execer}, Request{
		PM:       "npm",
		Args:     []string{"run", "build"},
		Dir:      dir,
		MCPPaths: []string{config},
		Options:  Options{Now: now},
	}, &bytes.Buffer{}, FormatTable)

	if !errors.Is(err, ErrBlocked) {
		t.Fatalf("Run error = %v, want ErrBlocked", err)
	}
	if len(execer.calls) != 0 {
		t.Fatalf("execer calls = %+v, want none", execer.calls)
	}
	if len(result.Matches) != 1 || result.Matches[0].Advisory.ID != "MAL-2026-0401" {
		t.Fatalf("matches = %+v, want the inventory advisory", result.Matches)
	}
}

func TestRunStaticPassAndResolutionUsePrefixDirectory(t *testing.T) {
	now := time.Date(2026, 12, 7, 12, 0, 0, 0, time.UTC)
	dir := t.TempDir()
	// The working directory looks clean; only the prefix project has the
	// signal and the dependency.
	writeFile(t, dir, "package.json", `{"dependencies":{"clean-dep":"1.0.0"}}`)
	prefix := filepath.Join(dir, "nested")
	if err := os.MkdirAll(prefix, 0o700); err != nil {
		t.Fatal(err)
	}
	writeFile(t, prefix, "package.json", `{"dependencies":{"evil-dep":"2.0.0"}}`)
	writeFile(t, prefix, ".npmrc", "ignore-scripts=false\n")

	matcher := &fakeMatcher{
		hits:    map[string][]malwaredb.Match{"npm|evil-dep|2.0.0": {{ID: "MAL-2026-0501"}}},
		checked: true,
	}
	result, err := Run(context.Background(), Deps{Matcher: matcher, Index: recentIndex(now)}, Request{
		PM:      "npm",
		Args:    []string{"install", "--prefix", "nested"},
		Dir:     dir,
		Options: Options{Now: now, Check: true},
	}, &bytes.Buffer{}, FormatTable)
	if !errors.Is(err, ErrBlocked) {
		t.Fatalf("Run error = %v, want ErrBlocked for the evil dependency", err)
	}
	if len(result.Specs) != 1 || result.Specs[0].Name != "evil-dep" {
		t.Fatalf("specs = %+v, want the prefix project's dependency", result.Specs)
	}
	if len(result.Verdict.Signals) != 1 || !strings.Contains(result.Verdict.Signals[0].Message, "re-enables install scripts") {
		t.Fatalf("signals = %+v, want the prefix project's .npmrc signal", result.Verdict.Signals)
	}
}

func TestRunNoGuardSkipsCheckAndExecs(t *testing.T) {
	matcher := &fakeMatcher{
		hits:    map[string][]malwaredb.Match{"npm|left-pad|1.0.0": {{ID: "MAL-2026-0001"}}},
		checked: true,
	}
	execer := &fakeExecer{}
	var out bytes.Buffer

	result, err := Run(context.Background(), Deps{Matcher: matcher, Execer: execer}, Request{
		PM:      "npm",
		Args:    []string{"install", "left-pad@1.0.0"},
		Dir:     t.TempDir(),
		Options: Options{NoGuard: true},
	}, &out, FormatTable)
	if err != nil {
		t.Fatalf("Run: %v", err)
	}
	if !result.Verdict.Proceed {
		t.Fatalf("Verdict = %+v, want proceed", result.Verdict)
	}
	if matcher.calls != nil {
		t.Fatalf("matcher calls = %v, want none under --no-guard", matcher.calls)
	}
	if len(execer.calls) != 1 {
		t.Fatalf("execer calls = %+v, want one", execer.calls)
	}
	if !strings.Contains(out.String(), "--no-guard") {
		t.Fatalf("verdict does not name the escape hatch:\n%s", out.String())
	}
}

// TestWriteReportUnpinnedCoverage: an unpinned match says which versions the
// advisory covers, in the table and in the JSON alike.
func TestWriteReportUnpinnedCoverage(t *testing.T) {
	result := Result{
		Verdict: Verdict{Blocked: true, Reason: "1 malicious-package advisory match(es), 3 without a pinned version"},
		Matches: []PackageMatch{
			{
				Ecosystem: "npm",
				Name:      "left-pad",
				Source:    "arguments",
				Advisory: malwaredb.Match{
					ID:               "MAL-2026-0001",
					Summary:          "Malicious releases of left-pad",
					Unpinned:         true,
					AffectedVersions: []string{"3.3.6", ">= 3.3.0 < 3.3.7"},
				},
			},
			{
				Ecosystem: "npm",
				Name:      "every-version",
				Source:    "arguments",
				Advisory: malwaredb.Match{
					ID:          "MAL-2026-0002",
					Unpinned:    true,
					AllVersions: true,
				},
			},
			{
				Ecosystem: "npm",
				Name:      "pinned",
				Version:   "1.0.0",
				Source:    "arguments",
				Advisory:  malwaredb.Match{ID: "MAL-2026-0003"},
			},
		},
	}

	var table bytes.Buffer
	if err := WriteReport(&table, result, FormatTable); err != nil {
		t.Fatalf("WriteReport: %v", err)
	}
	for _, want := range []string{
		"— malicious versions: 3.3.6, >= 3.3.0 < 3.3.7; pin a version to check it",
		"— all versions",
	} {
		if !strings.Contains(table.String(), want) {
			t.Fatalf("table is missing %q:\n%s", want, table.String())
		}
	}
	if n := strings.Count(table.String(), "pin a version to check it"); n != 1 {
		t.Fatalf("table mentions pinning %d times, want only the versioned unpinned match:\n%s", n, table.String())
	}

	var jsonOut bytes.Buffer
	if err := WriteReport(&jsonOut, result, FormatJSON); err != nil {
		t.Fatalf("WriteReport: %v", err)
	}
	// encoding/json escapes < and >, so the range is checked by its parts;
	// a consumer decodes the tag back to the readable form.
	for _, want := range []string{`"affected_versions"`, `"all_versions": true`, `3.3.6`, `3.3.0`} {
		if !strings.Contains(jsonOut.String(), want) {
			t.Fatalf("JSON is missing %q:\n%s", want, jsonOut.String())
		}
	}
}
