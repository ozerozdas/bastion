package main

import (
	"bytes"
	"context"
	"errors"
	"flag"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/ozerozdas/bastion/internal/guard"
	"github.com/ozerozdas/bastion/internal/malwaredb"
)

var updateGuardGolden = flag.Bool("update", false, "update the guard inventory golden file")

// fakeGuardMatcher answers inventory lookups from a fixed map, so the golden
// test needs no index cache and no network.
type fakeGuardMatcher struct {
	hits map[string][]malwaredb.Match
}

func (f fakeGuardMatcher) MatchPackage(_ context.Context, ecosystem, name, version string) ([]malwaredb.Match, bool, error) {
	return f.hits[ecosystem+"|"+name+"|"+version], true, nil
}

// guardFixtureDeps points the inventory at the checked-in fixture home. The
// paths use forward slashes so the golden file is the same on every OS.
func guardFixtureDeps() guardInventoryDeps {
	return guardInventoryDeps{
		editorRoots: []guard.EditorRoot{
			{Editor: guard.EditorVSCode, Path: "../../testdata/guard/home/.vscode/extensions"},
			{Editor: guard.EditorCursor, Path: "../../testdata/guard/home/.cursor/extensions"},
			{Editor: guard.EditorWindsurf, Path: "../../testdata/guard/home/.windsurf/extensions"},
			{Editor: guard.EditorVSCodium, Path: "../../testdata/guard/home/.vscode-oss/extensions"},
		},
		mcpPaths: []string{
			"../../testdata/guard/home/claude_desktop_config.json",
			"../../testdata/guard/home/.mcp.json",
			"../../testdata/guard/home/.cursor/mcp.json",
			"../../testdata/guard/home/.codeium/windsurf/mcp_config.json",
		},
		matcher: fakeGuardMatcher{hits: map[string][]malwaredb.Match{
			"VSCode|evil.publisher|2.0.0": {{ID: "MAL-2026-0003", Summary: "Malicious VS Code extension"}},
			"npm|evil-mcp|1.0.0":          {{ID: "MAL-2026-0401", Summary: "Malicious MCP server package"}},
		}},
		index: malwaredb.Status{
			Enabled: true,
			BuiltAt: time.Date(2026, 12, 1, 10, 0, 0, 0, time.UTC),
		},
		now: time.Date(2026, 12, 2, 10, 0, 0, 0, time.UTC),
	}
}

func TestGuardInventoryGolden(t *testing.T) {
	report, err := runGuardInventory(context.Background(), guardFixtureDeps())
	if err != nil {
		t.Fatalf("runGuardInventory: %v", err)
	}

	var out bytes.Buffer
	if err := writeGuardInventoryJSON(&out, report); err != nil {
		t.Fatalf("writeGuardInventoryJSON: %v", err)
	}

	const golden = "../../testdata/guard/inventory.golden.json"
	if *updateGuardGolden {
		if err := os.WriteFile(golden, out.Bytes(), 0o600); err != nil {
			t.Fatalf("update golden: %v", err)
		}
		return
	}

	want, err := os.ReadFile(golden)
	if err != nil {
		t.Fatalf("read golden: %v", err)
	}
	if !bytes.Equal(out.Bytes(), want) {
		t.Fatalf("inventory output changed; got:\n%s\nwant:\n%s\nrerun with -update and explain why in the PR", out.String(), want)
	}
}

func TestGuardInventoryTable(t *testing.T) {
	report, err := runGuardInventory(context.Background(), guardFixtureDeps())
	if err != nil {
		t.Fatalf("runGuardInventory: %v", err)
	}

	var out bytes.Buffer
	if err := writeGuardInventoryTable(&out, report); err != nil {
		t.Fatalf("writeGuardInventoryTable: %v", err)
	}

	for _, want := range []string{
		"malware index: on, built 2026-12-01T10:00:00Z",
		"EDITOR",
		"cursor.tool",
		"evil.publisher",
		"2.0.0",
		"MAL-2026-0003",
		"evil-mcp",
		"MAL-2026-0401",
		"local-tool",
		"unresolved (unsupported command: mytool)",
		"clean",
		"@modelcontextprotocol/server-filesystem",
		"mcp-server-git",
	} {
		if !strings.Contains(out.String(), want) {
			t.Fatalf("table is missing %q:\n%s", want, out.String())
		}
	}
}

func TestGuardInventoryTableListsScannedRoots(t *testing.T) {
	report, err := runGuardInventory(context.Background(), guardFixtureDeps())
	if err != nil {
		t.Fatalf("runGuardInventory: %v", err)
	}

	var out bytes.Buffer
	if err := writeGuardInventoryTable(&out, report); err != nil {
		t.Fatalf("writeGuardInventoryTable: %v", err)
	}

	for _, want := range []string{
		"extensions: vscode ../../testdata/guard/home/.vscode/extensions\n",
		"extensions: cursor ../../testdata/guard/home/.cursor/extensions\n",
	} {
		if !strings.Contains(out.String(), want) {
			t.Fatalf("table is missing scanned root %q:\n%s", want, out.String())
		}
	}
	for _, missing := range []string{"extensions: windsurf", "extensions: vscodium"} {
		if strings.Contains(out.String(), missing) {
			t.Fatalf("table lists the missing root %q:\n%s", missing, out.String())
		}
	}
}

func TestGuardInventoryTableShowsDisabledState(t *testing.T) {
	report, err := runGuardInventory(context.Background(), guardFixtureDeps())
	if err != nil {
		t.Fatalf("runGuardInventory: %v", err)
	}

	var out bytes.Buffer
	if err := writeGuardInventoryTable(&out, report); err != nil {
		t.Fatalf("writeGuardInventoryTable: %v", err)
	}

	for _, line := range strings.Split(out.String(), "\n") {
		fields := strings.Fields(line)
		if len(fields) >= 5 && fields[2] == "disabled.ext" {
			if fields[4] != "no" {
				t.Fatalf("disabled.ext ENABLED column = %q, want \"no\":\n%s", fields[4], out.String())
			}
			return
		}
	}
	t.Fatalf("table has no disabled.ext row:\n%s", out.String())
}

func TestGuardInventoryStaleIndex(t *testing.T) {
	deps := guardFixtureDeps()
	// Older than DefaultStaleAfter: a miss is no longer evidence of clean.
	deps.now = deps.index.BuiltAt.Add(8 * 24 * time.Hour)

	report, err := runGuardInventory(context.Background(), deps)
	if err != nil {
		t.Fatalf("runGuardInventory: %v", err)
	}
	if !report.IndexStale {
		t.Fatal("report.IndexStale = false, want true for an eight-day-old index")
	}
	if report.IndexAge != "192h0m0s" {
		t.Fatalf("report.IndexAge = %q, want 192h0m0s", report.IndexAge)
	}

	var out bytes.Buffer
	if err := writeGuardInventoryTable(&out, report); err != nil {
		t.Fatalf("writeGuardInventoryTable: %v", err)
	}
	table := out.String()
	if !strings.Contains(table, "stale") {
		t.Fatalf("table does not report the stale index:\n%s", table)
	}
	if !strings.Contains(table, "MAL-2026-0003") {
		t.Fatalf("a match stopped counting on a stale index:\n%s", table)
	}
	for _, line := range strings.Split(table, "\n") {
		fields := strings.Fields(line)
		if len(fields) >= 6 && fields[2] == "clean.ext" && fields[5] != "stale" {
			t.Fatalf("an unmatched entry on a stale index shows %q, want \"stale\":\n%s", fields[5], table)
		}
	}
}

func TestGuardInventoryNeverPrintsMCPArgumentValues(t *testing.T) {
	const token = "sup3r-secret-token"
	dir := t.TempDir()
	config := filepath.Join(dir, "mcp.json")
	body := `{"mcpServers":{"token-server":{"command":"npx","args":["--token","` + token + `","pkg"]}}}`
	if err := os.WriteFile(config, []byte(body), 0o600); err != nil {
		t.Fatal(err)
	}

	deps := guardInventoryDeps{
		mcpPaths: []string{config},
		matcher:  fakeGuardMatcher{hits: map[string][]malwaredb.Match{}},
		index:    malwaredb.Status{Enabled: true, BuiltAt: time.Date(2026, 12, 1, 10, 0, 0, 0, time.UTC)},
		now:      time.Date(2026, 12, 2, 10, 0, 0, 0, time.UTC),
	}
	report, err := runGuardInventory(context.Background(), deps)
	if err != nil {
		t.Fatalf("runGuardInventory: %v", err)
	}

	var jsonOut, tableOut bytes.Buffer
	if err := writeGuardInventoryJSON(&jsonOut, report); err != nil {
		t.Fatalf("writeGuardInventoryJSON: %v", err)
	}
	if err := writeGuardInventoryTable(&tableOut, report); err != nil {
		t.Fatalf("writeGuardInventoryTable: %v", err)
	}
	for name, out := range map[string]string{"json": jsonOut.String(), "table": tableOut.String()} {
		if strings.Contains(out, token) {
			t.Fatalf("%s output echoed an MCP argument value:\n%s", name, out)
		}
		if !strings.Contains(out, "unresolved") {
			t.Fatalf("%s output does not report the unknown option as unresolved:\n%s", name, out)
		}
	}
}

func TestGuardMCPPaths(t *testing.T) {
	paths := guardMCPPaths("/home/user", "/home/user/.config", "/work")

	want := []string{
		"/home/user/.config/Claude/claude_desktop_config.json",
		"/work/.mcp.json",
		"/home/user/.cursor/mcp.json",
		"/home/user/.codeium/windsurf/mcp_config.json",
	}
	if strings.Join(paths, "\n") != strings.Join(want, "\n") {
		t.Fatalf("paths = %v, want %v", paths, want)
	}

	if got := guardMCPPaths("", "", ""); len(got) != 0 {
		t.Fatalf("paths = %v, want none when no base is known", got)
	}
}

func TestParseGuardShimArgs(t *testing.T) {
	tests := []struct {
		name          string
		args          []string
		wantStrict    bool
		wantNoStrict  bool
		wantOffline   bool
		wantNoGuard   bool
		wantCheck     bool
		wantStale     time.Duration
		wantFormat    string
		wantForwarded []string
		wantHelp      bool
	}{
		{
			name:          "no flags forwards every argument",
			args:          []string{"install", "--save-dev", "left-pad"},
			wantStale:     guard.DefaultStaleAfter,
			wantFormat:    "table",
			wantForwarded: []string{"install", "--save-dev", "left-pad"},
		},
		{
			name:          "all flags before the command",
			args:          []string{"--strict", "--allow-stale", "1h", "--check", "--format", "json", "install", "left-pad"},
			wantStrict:    true,
			wantCheck:     true,
			wantStale:     time.Hour,
			wantFormat:    "json",
			wantForwarded: []string{"install", "left-pad"},
		},
		{
			name:          "inline values",
			args:          []string{"--allow-stale=2h", "--format=json", "--strict=false", "ci"},
			wantNoStrict:  true,
			wantStale:     2 * time.Hour,
			wantFormat:    "json",
			wantForwarded: []string{"ci"},
		},
		{
			name:          "an explicit --strict=false is the CI opt-out",
			args:          []string{"--strict=false", "ci"},
			wantNoStrict:  true,
			wantStale:     guard.DefaultStaleAfter,
			wantFormat:    "table",
			wantForwarded: []string{"ci"},
		},
		{
			name:          "a bare -- ends the guard flags and is not forwarded",
			args:          []string{"--strict", "--", "--no-guard"},
			wantStrict:    true,
			wantStale:     guard.DefaultStaleAfter,
			wantFormat:    "table",
			wantForwarded: []string{"--no-guard"},
		},
		{
			name:          "offline is forwarded to npm as well",
			args:          []string{"--offline", "install", "left-pad"},
			wantOffline:   true,
			wantStale:     guard.DefaultStaleAfter,
			wantFormat:    "table",
			wantForwarded: []string{"--offline", "install", "left-pad"},
		},
		{
			name:          "no-guard",
			args:          []string{"--no-guard", "install"},
			wantNoGuard:   true,
			wantStale:     guard.DefaultStaleAfter,
			wantFormat:    "table",
			wantForwarded: []string{"install"},
		},
		{
			name:          "an unknown first flag belongs to npm",
			args:          []string{"--prefix", "/tmp/project", "--strict", "install"},
			wantStale:     guard.DefaultStaleAfter,
			wantFormat:    "table",
			wantForwarded: []string{"--prefix", "/tmp/project", "--strict", "install"},
		},
		{
			name:          "a shim flag after the command belongs to npm",
			args:          []string{"install", "--strict"},
			wantStale:     guard.DefaultStaleAfter,
			wantFormat:    "table",
			wantForwarded: []string{"install", "--strict"},
		},
		{
			name:       "help",
			args:       []string{"--help", "install"},
			wantStale:  guard.DefaultStaleAfter,
			wantFormat: "table",
			wantHelp:   true,
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			opts, forwarded, help, err := parseGuardShimArgs(tc.args)
			if err != nil {
				t.Fatalf("parseGuardShimArgs: %v", err)
			}
			if help != tc.wantHelp {
				t.Fatalf("help = %v, want %v", help, tc.wantHelp)
			}
			if opts.strict != tc.wantStrict || opts.noStrict != tc.wantNoStrict ||
				opts.offline != tc.wantOffline ||
				opts.noGuard != tc.wantNoGuard || opts.check != tc.wantCheck ||
				opts.staleAfter != tc.wantStale || opts.format != tc.wantFormat {
				t.Fatalf("opts = %+v, want strict=%v no-strict=%v offline=%v no-guard=%v check=%v stale=%v format=%s",
					opts, tc.wantStrict, tc.wantNoStrict, tc.wantOffline, tc.wantNoGuard, tc.wantCheck, tc.wantStale, tc.wantFormat)
			}
			if strings.Join(forwarded, "\x00") != strings.Join(tc.wantForwarded, "\x00") {
				t.Fatalf("forwarded = %v, want %v", forwarded, tc.wantForwarded)
			}
		})
	}
}

// TestGuardOfflineIsForwardedToNpmOnly: the guard's own --offline stays in
// npm's argv, as M1 did, but is not injected into the other managers' command
// lines: they must resolve on what the user typed. After the command the flag
// belongs to the manager and is forwarded for every one of them.
func TestGuardOfflineIsForwardedToNpmOnly(t *testing.T) {
	tests := []struct {
		pm   string
		args []string
		want []string
	}{
		{"npm", []string{"--offline", "install", "left-pad"}, []string{"--offline", "install", "left-pad"}},
		{"pnpm", []string{"--offline", "install", "left-pad"}, []string{"install", "left-pad"}},
		{"yarn", []string{"--offline", "install", "left-pad"}, []string{"install", "left-pad"}},
		{"bun", []string{"--offline", "x", "evil"}, []string{"x", "evil"}},
	}
	for _, tc := range tests {
		t.Run(tc.pm, func(t *testing.T) {
			opts, forwarded, help, err := parseGuardShimArgsFor(tc.pm, tc.args)
			if err != nil {
				t.Fatalf("parseGuardShimArgsFor: %v", err)
			}
			if help {
				t.Fatal("help = true, want false")
			}
			if !opts.offline {
				t.Fatal("offline = false, want the guard flag honoured")
			}
			if strings.Join(forwarded, "\x00") != strings.Join(tc.want, "\x00") {
				t.Fatalf("forwarded = %v, want %v", forwarded, tc.want)
			}
		})
	}

	// A manager's own --offline after the command is forwarded untouched.
	if _, forwarded, _, err := parseGuardShimArgsFor("bun", []string{"install", "--offline"}); err != nil {
		t.Fatalf("parseGuardShimArgsFor: %v", err)
	} else if strings.Join(forwarded, "\x00") != "install\x00--offline" {
		t.Fatalf("forwarded = %v, want bun's own --offline kept", forwarded)
	}
}

func TestParseGuardShimArgsRejectsBadValues(t *testing.T) {
	for _, args := range [][]string{
		{"--allow-stale", "soon", "install"},
		{"--allow-stale=-1h", "install"},
		{"--allow-stale", "install"},
		{"--format", "yaml", "install"},
		{"--strict=maybe", "install"},
	} {
		if _, _, _, err := parseGuardShimArgs(args); err == nil {
			t.Fatalf("parseGuardShimArgs(%v) accepted a bad value", args)
		}
	}
}

func TestIsCI(t *testing.T) {
	for value, want := range map[string]bool{
		"":      false,
		"0":     false,
		"false": false,
		"no":    false,
		"off":   false,
		"true":  true,
		"1":     true,
		"yes":   true,
	} {
		if got := isCI(value); got != want {
			t.Fatalf("isCI(%q) = %v, want %v", value, got, want)
		}
	}
}

func TestExitCodeGuardBlock(t *testing.T) {
	if got := exitCode(errGuardBlock); got != 3 {
		t.Fatalf("exitCode(errGuardBlock) = %d, want 3", got)
	}
	if got := exitCode(fmt.Errorf("wrapped: %w", errGuardBlock)); got != 3 {
		t.Fatalf("exitCode(wrapped guard block) = %d, want 3", got)
	}
}

// fakeGuardExecer records the exec calls the shim allows.
type fakeGuardExecer struct {
	calls []guardExecCall
}

type guardExecCall struct {
	name string
	args []string
}

func (f *fakeGuardExecer) Exec(name string, args []string) error {
	f.calls = append(f.calls, guardExecCall{name: name, args: args})
	return nil
}

// guardNPMFixtureDeps is a shim wired to a fake index and a fake execer.
func guardNPMFixtureDeps(t *testing.T) guardNPMDeps {
	t.Helper()
	return guardNPMDeps{
		cwd:     t.TempDir(),
		matcher: fakeGuardMatcher{hits: map[string][]malwaredb.Match{}},
		index:   malwaredb.Status{Enabled: true, BuiltAt: time.Date(2026, 12, 7, 10, 0, 0, 0, time.UTC)},
		execer:  &fakeGuardExecer{},
		out:     &bytes.Buffer{},
		errOut:  &bytes.Buffer{},
		now:     time.Date(2026, 12, 7, 12, 0, 0, 0, time.UTC),
	}
}

func TestRunGuardNPMExecsCleanInstall(t *testing.T) {
	deps := guardNPMFixtureDeps(t)
	shim := defaultGuardShimOptions()
	args := []string{"install", "left-pad@1.0.0"}

	if err := runGuardNPM(context.Background(), deps, shim, args); err != nil {
		t.Fatalf("runGuardNPM: %v", err)
	}
	execer := deps.execer.(*fakeGuardExecer)
	if len(execer.calls) != 1 || execer.calls[0].name != "npm" {
		t.Fatalf("exec calls = %+v, want npm", execer.calls)
	}
	if strings.Join(execer.calls[0].args, " ") != strings.Join(args, " ") {
		t.Fatalf("exec args = %v, want %v", execer.calls[0].args, args)
	}
	if out := deps.errOut.(*bytes.Buffer).String(); !strings.Contains(out, "proceed: clean") {
		t.Fatalf("stderr = %q, want the verdict", out)
	}
	if out := deps.out.(*bytes.Buffer).String(); out != "" {
		t.Fatalf("stdout = %q, want empty so npm owns stdout", out)
	}
}

func TestRunGuardNPMCheckBlocksWithoutExec(t *testing.T) {
	deps := guardNPMFixtureDeps(t)
	deps.matcher = fakeGuardMatcher{hits: map[string][]malwaredb.Match{
		"npm|left-pad|1.0.0": {{ID: "MAL-2026-0001"}},
	}}
	shim := defaultGuardShimOptions()
	shim.check = true
	shim.format = "json"

	err := runGuardNPM(context.Background(), deps, shim, []string{"install", "left-pad@1.0.0"})
	if !errors.Is(err, errGuardBlock) {
		t.Fatalf("runGuardNPM error = %v, want errGuardBlock", err)
	}
	if execer := deps.execer.(*fakeGuardExecer); len(execer.calls) != 0 {
		t.Fatalf("exec calls = %+v, want none for --check", execer.calls)
	}
	if out := deps.out.(*bytes.Buffer).String(); !strings.Contains(out, `"blocked": true`) {
		t.Fatalf("stdout = %q, want the JSON verdict", out)
	}
	if out := deps.errOut.(*bytes.Buffer).String(); out != "" {
		t.Fatalf("stderr = %q, want empty in --check", out)
	}
}

func TestStripGlobalFlags(t *testing.T) {
	tests := []struct {
		name          string
		args          []string
		wantForwarded []string
		wantDataDir   string
		wantCacheDir  string
		wantFormat    string
		wantLevel     string
		wantChanged   bool
	}{
		{
			name:          "before the shim flags",
			args:          []string{"--data-dir", "D", "--strict", "install", "left-pad"},
			wantForwarded: []string{"--strict", "install", "left-pad"},
			wantDataDir:   "D",
			wantChanged:   true,
		},
		{
			name:          "inline values",
			args:          []string{"--cache-dir=C", "--log-format=json", "--log-level", "debug", "ci"},
			wantForwarded: []string{"ci"},
			wantCacheDir:  "C",
			wantFormat:    "json",
			wantLevel:     "debug",
			wantChanged:   true,
		},
		{
			name:          "between the shim flags",
			args:          []string{"--offline", "--data-dir", "D", "--strict", "install"},
			wantForwarded: []string{"--offline", "--strict", "install"},
			wantDataDir:   "D",
			wantChanged:   true,
		},
		{
			name:          "nothing after the npm command is stripped",
			args:          []string{"install", "--data-dir", "D"},
			wantForwarded: []string{"install", "--data-dir", "D"},
		},
		{
			name:          "an option the shim does not know ends the prefix",
			args:          []string{"--prefix", "/tmp/project", "--data-dir", "D", "install"},
			wantForwarded: []string{"--prefix", "/tmp/project", "--data-dir", "D", "install"},
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			opts := &rootOptions{}
			forwarded, changed, err := stripGlobalFlags(opts, "npm", tc.args)
			if err != nil {
				t.Fatalf("stripGlobalFlags: %v", err)
			}
			if changed != tc.wantChanged {
				t.Fatalf("changed = %v, want %v", changed, tc.wantChanged)
			}
			if strings.Join(forwarded, "\x00") != strings.Join(tc.wantForwarded, "\x00") {
				t.Fatalf("forwarded = %v, want %v", forwarded, tc.wantForwarded)
			}
			if opts.dataDir != tc.wantDataDir || opts.cacheDir != tc.wantCacheDir ||
				opts.logFormat != tc.wantFormat || opts.logLevel != tc.wantLevel {
				t.Fatalf("opts = %+v, want data-dir=%q cache-dir=%q log-format=%q log-level=%q",
					opts, tc.wantDataDir, tc.wantCacheDir, tc.wantFormat, tc.wantLevel)
			}
		})
	}
}

func TestStripGlobalFlagsNeedsAValue(t *testing.T) {
	for _, args := range [][]string{
		{"--data-dir"},
		{"--cache-dir"},
		{"--log-format"},
		{"--log-level"},
	} {
		if _, _, err := stripGlobalFlags(&rootOptions{}, "npm", args); err == nil {
			t.Fatalf("stripGlobalFlags(%v) accepted a missing value", args)
		}
	}
}

// TestGuardNPMAppliesGlobalFlagsInBothPositions runs the real command tree:
// cobra leaves the root's persistent flags in npm's arguments because the
// subcommand disables flag parsing, and the shim must apply them itself rather
// than forwarding them to npm.
func TestGuardNPMAppliesGlobalFlagsInBothPositions(t *testing.T) {
	dataDir := t.TempDir()
	service := malwaredb.New(malwaredb.Config{DataDir: dataDir, CacheDir: filepath.Join(dataDir, "cache")})
	if err := service.SetEnabled(true); err != nil {
		t.Fatalf("SetEnabled: %v", err)
	}

	tests := []struct {
		name string
		args []string
	}{
		{
			name: "before the command",
			args: []string{"--data-dir", dataDir, "guard", "npm", "install", "left-pad@1.0.0"},
		},
		{
			name: "after guard npm",
			args: []string{"guard", "npm", "--data-dir", dataDir, "install", "left-pad@1.0.0"},
		},
		{
			name: "inline value",
			args: []string{"guard", "npm", "--data-dir=" + dataDir, "install", "left-pad@1.0.0"},
		},
		{
			name: "after a shim flag",
			args: []string{"guard", "npm", "--strict", "--data-dir", dataDir, "install", "left-pad@1.0.0"},
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			execer := &fakeGuardExecer{}
			opts := &rootOptions{guardNPMDeps: func(o *rootOptions, _ guardShimOptions) (guardNPMDeps, error) {
				// The index setting lives in --data-dir: reading it here proves
				// the flag reached the process configuration, not npm.
				if !newMalwareIndexService(o.paths).Enabled() {
					t.Errorf("malware index setting was not read from %s", o.paths.DataDir)
				}
				deps := guardNPMFixtureDeps(t)
				deps.execer = execer
				return deps, nil
			}}
			cmd := newRootCmdWithOptions(opts)
			cmd.SetArgs(tc.args)
			cmd.SetOut(&bytes.Buffer{})
			cmd.SetErr(&bytes.Buffer{})

			if err := cmd.Execute(); err != nil {
				t.Fatalf("Execute: %v", err)
			}
			if len(execer.calls) != 1 {
				t.Fatalf("exec calls = %+v, want one", execer.calls)
			}
			got := execer.calls[0].args
			want := []string{"install", "left-pad@1.0.0"}
			if strings.Join(got, "\x00") != strings.Join(want, "\x00") {
				t.Fatalf("npm args = %v, want %v without bastion's flags", got, want)
			}
		})
	}
}

// TestGuardNPMDoubleDashIsNotForwarded: a bare -- ends the guard's flags and
// is dropped, so the manager never sees a -- the caller used to separate them.
func TestGuardNPMDoubleDashIsNotForwarded(t *testing.T) {
	execer := &fakeGuardExecer{}
	opts := &rootOptions{guardNPMDeps: func(_ *rootOptions, shim guardShimOptions) (guardNPMDeps, error) {
		if !shim.strict {
			t.Error("--strict before -- was not applied")
		}
		deps := guardNPMFixtureDeps(t)
		deps.cwd = "../../testdata/guard/ci-smoke"
		deps.execer = execer
		return deps, nil
	}}
	args := []string{"guard", "npm", "--strict", "--", "ci", "--no-guard", "--save-dev"}
	cmd := newRootCmdWithOptions(opts)
	cmd.SetArgs(args)
	cmd.SetOut(&bytes.Buffer{})
	cmd.SetErr(&bytes.Buffer{})

	if err := cmd.Execute(); err != nil {
		t.Fatalf("Execute: %v", err)
	}
	if len(execer.calls) != 1 {
		t.Fatalf("exec calls = %+v, want one", execer.calls)
	}
	want := []string{"ci", "--no-guard", "--save-dev"}
	if strings.Join(execer.calls[0].args, "\x00") != strings.Join(want, "\x00") {
		t.Fatalf("npm args = %v, want %v", execer.calls[0].args, want)
	}
}

// TestGuardNPMKeepsTrailingGlobalFlag: an option after the npm command
// belongs to npm, which may have a flag of the same name; it is forwarded.
func TestGuardNPMKeepsTrailingGlobalFlag(t *testing.T) {
	dataDir := t.TempDir()
	execer := &fakeGuardExecer{}
	opts := &rootOptions{guardNPMDeps: func(o *rootOptions, _ guardShimOptions) (guardNPMDeps, error) {
		if o.paths.DataDir == dataDir {
			t.Error("a --data-dir after the npm command was applied to bastion")
		}
		deps := guardNPMFixtureDeps(t)
		deps.execer = execer
		return deps, nil
	}}
	args := []string{"guard", "npm", "install", "left-pad@1.0.0", "--data-dir", dataDir}
	cmd := newRootCmdWithOptions(opts)
	cmd.SetArgs(args)
	cmd.SetOut(&bytes.Buffer{})
	cmd.SetErr(&bytes.Buffer{})

	if err := cmd.Execute(); err != nil {
		t.Fatalf("Execute: %v", err)
	}
	if len(execer.calls) != 1 {
		t.Fatalf("exec calls = %+v, want one", execer.calls)
	}
	want := []string{"install", "left-pad@1.0.0", "--data-dir", dataDir}
	if strings.Join(execer.calls[0].args, "\x00") != strings.Join(want, "\x00") {
		t.Fatalf("npm args = %v, want %v", execer.calls[0].args, want)
	}
}

// TestGuardRunsEachPackageManager runs the real command tree once per supported
// manager. Each one must receive its own name and its original arguments, with
// bastion's global flags applied rather than forwarded.
func TestGuardRunsEachPackageManager(t *testing.T) {
	dataDir := t.TempDir()
	service := malwaredb.New(malwaredb.Config{DataDir: dataDir, CacheDir: filepath.Join(dataDir, "cache")})
	if err := service.SetEnabled(true); err != nil {
		t.Fatalf("SetEnabled: %v", err)
	}

	tests := []struct {
		pm   string
		args []string
	}{
		{pm: "npm", args: []string{"install", "left-pad@1.0.0"}},
		{pm: "pnpm", args: []string{"add", "left-pad@1.0.0"}},
		{pm: "yarn", args: []string{"add", "left-pad@1.0.0"}},
		{pm: "bun", args: []string{"add", "left-pad@1.0.0"}},
		{pm: "npx", args: []string{"left-pad@1.0.0"}},
		{pm: "bunx", args: []string{"left-pad@1.0.0"}},
		{pm: "pip", args: []string{"install", "left-pad==1.0.0"}},
		{pm: "uv", args: []string{"sync"}},
		{pm: "pipx", args: []string{"install", "left-pad==1.0.0"}},
		{pm: "uvx", args: []string{"left-pad@1.0.0"}},
	}

	for _, tc := range tests {
		t.Run(tc.pm, func(t *testing.T) {
			execer := &fakeGuardExecer{}
			opts := &rootOptions{guardPMDeps: func(o *rootOptions, pm string, _ guardShimOptions) (guardNPMDeps, error) {
				if pm != tc.pm {
					t.Errorf("deps requested for %q, want %q", pm, tc.pm)
				}
				// The index setting lives in --data-dir: reading it here
				// proves the flag reached the process configuration, not the
				// package manager.
				if !newMalwareIndexService(o.paths).Enabled() {
					t.Errorf("malware index setting was not read from %s", o.paths.DataDir)
				}
				deps := guardNPMFixtureDeps(t)
				deps.execer = execer
				return deps, nil
			}}

			argv := append([]string{"guard", tc.pm, "--data-dir", dataDir}, tc.args...)
			cmd := newRootCmdWithOptions(opts)
			cmd.SetArgs(argv)
			cmd.SetOut(&bytes.Buffer{})
			cmd.SetErr(&bytes.Buffer{})

			if err := cmd.Execute(); err != nil {
				t.Fatalf("Execute: %v", err)
			}
			if len(execer.calls) != 1 {
				t.Fatalf("exec calls = %+v, want one", execer.calls)
			}
			if got := execer.calls[0].name; got != tc.pm {
				t.Fatalf("exec name = %q, want %q", got, tc.pm)
			}
			if got := execer.calls[0].args; strings.Join(got, "\x00") != strings.Join(tc.args, "\x00") {
				t.Fatalf("%s args = %v, want %v without bastion's flags", tc.pm, got, tc.args)
			}
		})
	}
}

// TestGuardStrictBlocksIncompleteViaCLI drives an incomplete resolution through
// the real command tree: pnpm dlx with an option the resolver does not know may
// fetch and run anything, so --strict must block it and never run pnpm.
func TestGuardStrictBlocksIncompleteViaCLI(t *testing.T) {
	execer := &fakeGuardExecer{}
	opts := &rootOptions{guardPMDeps: func(_ *rootOptions, pm string, _ guardShimOptions) (guardNPMDeps, error) {
		if pm != "pnpm" {
			t.Errorf("deps requested for %q, want pnpm", pm)
		}
		deps := guardNPMFixtureDeps(t)
		deps.execer = execer
		return deps, nil
	}}

	cmd := newRootCmdWithOptions(opts)
	cmd.SetArgs([]string{"guard", "pnpm", "--strict", "dlx", "--mystery", "left-pad"})
	var stderr bytes.Buffer
	cmd.SetOut(&bytes.Buffer{})
	cmd.SetErr(&stderr)

	err := cmd.Execute()
	if !errors.Is(err, errGuardBlock) {
		t.Fatalf("Execute error = %v, want errGuardBlock", err)
	}
	if got := exitCode(err); got != 3 {
		t.Fatalf("exitCode = %d, want 3", got)
	}
	if len(execer.calls) != 0 {
		t.Fatalf("exec calls = %+v, want none for a blocked invocation", execer.calls)
	}
	if !strings.Contains(stderr.String(), "blocked") {
		t.Fatalf("stderr = %q, want the block verdict", stderr.String())
	}
}
