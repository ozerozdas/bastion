package main

import (
	"bytes"
	"context"
	"flag"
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
