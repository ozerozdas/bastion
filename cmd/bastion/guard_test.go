package main

import (
	"bytes"
	"context"
	"flag"
	"os"
	"strings"
	"testing"
	"time"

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
		extensionsRoot: "../../testdata/guard/home/.vscode/extensions",
		mcpPaths: []string{
			"../../testdata/guard/home/claude_desktop_config.json",
			"../../testdata/guard/home/.mcp.json",
			"../../testdata/guard/home/.cursor/mcp.json",
			"../../testdata/guard/home/.codeium/windsurf/mcp_config.json",
		},
		matcher: fakeGuardMatcher{hits: map[string][]malwaredb.Match{
			"vscode|evil.publisher|2.0.0": {{ID: "MAL-2026-0003", Summary: "Malicious VS Code extension"}},
			"npm|evil-mcp|1.0.0":          {{ID: "MAL-2026-0401", Summary: "Malicious MCP server package"}},
		}},
		index: malwaredb.Status{
			Enabled: true,
			BuiltAt: time.Date(2026, 12, 1, 10, 0, 0, 0, time.UTC),
		},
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
		"evil.publisher",
		"2.0.0",
		"MAL-2026-0003",
		"evil-mcp",
		"MAL-2026-0401",
		"local-tool",
		"unresolved (unsupported command: /usr/local/bin/mytool)",
		"clean",
		"@modelcontextprotocol/server-filesystem",
		"mcp-server-git",
	} {
		if !strings.Contains(out.String(), want) {
			t.Fatalf("table is missing %q:\n%s", want, out.String())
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
