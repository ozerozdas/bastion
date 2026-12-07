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

// TestResolveExecutor covers the executor table: the exact package an npx or
// bunx line runs, and every shape that must stay unresolved instead of being
// guessed.
func TestResolveExecutor(t *testing.T) {
	tests := []struct {
		name           string
		pm             string
		args           []string
		want           []PkgSpec
		wantUnres      string
		wantIncomplete bool
	}{
		{
			name: "npx pinned with yes",
			pm:   "npx",
			args: []string{"-y", "left-pad@1.0.0"},
			want: []PkgSpec{{Ecosystem: EcosystemNPM, Name: "left-pad", Version: "1.0.0"}},
		},
		{
			name: "npx unpinned",
			pm:   "npx",
			args: []string{"left-pad"},
			want: []PkgSpec{{Ecosystem: EcosystemNPM, Name: "left-pad"}},
		},
		{
			name: "npx tag is not a pin",
			pm:   "npx",
			args: []string{"left-pad@latest"},
			want: []PkgSpec{{Ecosystem: EcosystemNPM, Name: "left-pad"}},
		},
		{
			name: "npx package flag",
			pm:   "npx",
			args: []string{"-p", "@angular/cli", "ng", "new"},
			want: []PkgSpec{{Ecosystem: EcosystemNPM, Name: "@angular/cli"}},
		},
		{
			name: "npx inline package flag",
			pm:   "npx",
			args: []string{"--package=left-pad@1.0.0", "some-bin"},
			want: []PkgSpec{{Ecosystem: EcosystemNPM, Name: "left-pad", Version: "1.0.0"}},
		},
		{
			name: "bunx pinned",
			pm:   "bunx",
			args: []string{"left-pad@1.0.0"},
			want: []PkgSpec{{Ecosystem: EcosystemNPM, Name: "left-pad", Version: "1.0.0"}},
		},
		{
			name: "bunx package flag",
			pm:   "bunx",
			args: []string{"-p", "@angular/cli", "ng"},
			want: []PkgSpec{{Ecosystem: EcosystemNPM, Name: "@angular/cli"}},
		},
		{
			name:           "git dependency is unresolved",
			pm:             "npx",
			args:           []string{"github:user/repo"},
			wantUnres:      "a dependency that is not a registry package: npx",
			wantIncomplete: true,
		},
		{
			name:           "local path is unresolved",
			pm:             "npx",
			args:           []string{"./local-cli"},
			wantUnres:      "a path that is not a registry package: npx",
			wantIncomplete: true,
		},
		{
			name:           "unknown option is unresolved",
			pm:             "npx",
			args:           []string{"--mystery", "left-pad"},
			wantUnres:      "unknown option: npx",
			wantIncomplete: true,
		},
		{
			name:           "no package is unresolved",
			pm:             "npx",
			args:           []string{"-y"},
			wantUnres:      "no package argument: npx",
			wantIncomplete: true,
		},
		{
			name:           "several packages are unresolved",
			pm:             "npx",
			args:           []string{"-p", "a", "-p", "b"},
			wantUnres:      "multiple package arguments: npx",
			wantIncomplete: true,
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			got := Resolve(tc.pm, t.TempDir(), tc.args)
			if !equalSpecs(got.Specs, tc.want) {
				t.Fatalf("specs = %+v, want %+v", got.Specs, tc.want)
			}
			if !equalStrings(got.Unresolved, nilIfEmpty(tc.wantUnres)) {
				t.Fatalf("unresolved = %v, want %q", got.Unresolved, tc.wantUnres)
			}
			if got.Incomplete != tc.wantIncomplete {
				t.Fatalf("incomplete = %v, want %v", got.Incomplete, tc.wantIncomplete)
			}
			if len(tc.want) > 0 && got.Source != "arguments" {
				t.Fatalf("source = %q, want arguments", got.Source)
			}
		})
	}
}

// TestResolveExecutorAgreesWithInventory: the guard and the MCP inventory use
// one resolver, so a server they both name is the same package at the same
// version.
func TestResolveExecutorAgreesWithInventory(t *testing.T) {
	dir := t.TempDir()
	config := filepath.Join(dir, ".mcp.json")
	body := `{"mcpServers":{"pinned":{"command":"npx","args":["evil-mcp@1.0.0"]},` +
		`"scoped":{"command":"bunx","args":["@scope/server@2.0.0"]}}}`
	writeFile(t, dir, ".mcp.json", body)

	entries := ReadMCPServers([]string{config})
	byName := make(map[string]InventoryEntry, len(entries))
	for _, entry := range entries {
		byName[entry.Name] = entry
	}

	for _, tc := range []struct {
		pm  string
		arg string
	}{
		{"npx", "evil-mcp@1.0.0"},
		{"bunx", "@scope/server@2.0.0"},
	} {
		resolved := ResolveExecutor(tc.pm, []string{tc.arg})
		if len(resolved.Specs) != 1 {
			t.Fatalf("%s %s = %+v, want one spec", tc.pm, tc.arg, resolved)
		}
		entry, ok := byName[resolved.Specs[0].Name]
		if !ok {
			t.Fatalf("the inventory did not resolve %q", resolved.Specs[0].Name)
		}
		if entry.Version != resolved.Specs[0].Version {
			t.Fatalf("inventory version %q, executor version %q", entry.Version, resolved.Specs[0].Version)
		}
	}
}

// nilIfEmpty turns "" into a nil list so equalStrings can compare a missing
// reason with an empty one.
func nilIfEmpty(value string) []string {
	if value == "" {
		return nil
	}
	return []string{value}
}

// TestRunEachManagerBlocksAndProceeds runs one end-to-end check per package
// manager against the fake execer, so every manager goes through the same
// match and policy path.
func TestRunEachManagerBlocksAndProceeds(t *testing.T) {
	now := time.Date(2026, 12, 7, 12, 0, 0, 0, time.UTC)

	tests := []struct {
		pm   string
		args []string
	}{
		{"npm", []string{"install", "left-pad@1.0.0"}},
		{"pnpm", []string{"add", "left-pad@1.0.0"}},
		{"yarn", []string{"add", "left-pad@1.0.0"}},
		{"bun", []string{"add", "left-pad@1.0.0"}},
		{"npx", []string{"-y", "left-pad@1.0.0"}},
		{"bunx", []string{"left-pad@1.0.0"}},
	}

	for _, tc := range tests {
		t.Run(tc.pm, func(t *testing.T) {
			dir := t.TempDir()
			// A clean project for the managers that read one.
			writeFile(t, dir, "package.json", `{"dependencies":{}}`)

			blocked := &fakeExecer{}
			result, err := Run(context.Background(), Deps{
				Matcher: &fakeMatcher{
					hits:    map[string][]malwaredb.Match{"npm|left-pad|1.0.0": {{ID: "MAL-2026-0001"}}},
					checked: true,
				},
				Index:  recentIndex(now),
				Execer: blocked,
			}, Request{
				PM:      tc.pm,
				Args:    tc.args,
				Dir:     dir,
				Options: Options{Now: now},
			}, &bytes.Buffer{}, FormatTable)
			if !errors.Is(err, ErrBlocked) {
				t.Fatalf("Run error = %v, want ErrBlocked", err)
			}
			if !result.Verdict.Blocked || len(blocked.calls) != 0 {
				t.Fatalf("verdict = %+v, exec calls = %+v, want a block with no exec", result.Verdict, blocked.calls)
			}
			if len(result.Specs) != 1 || result.Specs[0].Name != "left-pad" || result.Specs[0].Version != "1.0.0" {
				t.Fatalf("specs = %+v, want left-pad@1.0.0", result.Specs)
			}

			clean := &fakeExecer{}
			_, err = Run(context.Background(), Deps{
				Matcher: &fakeMatcher{checked: true},
				Index:   recentIndex(now),
				Execer:  clean,
			}, Request{
				PM:      tc.pm,
				Args:    tc.args,
				Dir:     dir,
				Options: Options{Now: now},
			}, &bytes.Buffer{}, FormatTable)
			if err != nil {
				t.Fatalf("Run(clean): %v", err)
			}
			if len(clean.calls) != 1 || clean.calls[0].name != tc.pm {
				t.Fatalf("exec calls = %+v, want one %s call", clean.calls, tc.pm)
			}
			if !equalStrings(clean.calls[0].args, tc.args) {
				t.Fatalf("exec args = %v, want the original %v", clean.calls[0].args, tc.args)
			}
		})
	}
}

// TestRunPMIncompleteBlocksUnderStrict: a manager whose invocation cannot be
// resolved fail-closes under --strict.
func TestRunPMIncompleteBlocksUnderStrict(t *testing.T) {
	now := time.Date(2026, 12, 7, 12, 0, 0, 0, time.UTC)
	execer := &fakeExecer{}
	_, err := Run(context.Background(), Deps{
		Matcher: &fakeMatcher{checked: true},
		Index:   recentIndex(now),
		Execer:  execer,
	}, Request{
		PM:      "pnpm",
		Args:    []string{"add", "file:../local"},
		Dir:     t.TempDir(),
		Options: Options{Now: now, Strict: true},
	}, &bytes.Buffer{}, FormatTable)
	if !errors.Is(err, ErrBlocked) {
		t.Fatalf("Run error = %v, want ErrBlocked", err)
	}
	if len(execer.calls) != 0 {
		t.Fatalf("exec calls = %+v, want none", execer.calls)
	}

	// Interactively the same invocation warns and proceeds.
	execer = &fakeExecer{}
	_, err = Run(context.Background(), Deps{
		Matcher: &fakeMatcher{checked: true},
		Index:   recentIndex(now),
		Execer:  execer,
	}, Request{
		PM:      "pnpm",
		Args:    []string{"add", "file:../local"},
		Dir:     t.TempDir(),
		Options: Options{Now: now},
	}, &bytes.Buffer{}, FormatTable)
	if err != nil {
		t.Fatalf("Run: %v", err)
	}
	if len(execer.calls) != 1 {
		t.Fatalf("exec calls = %+v, want one", execer.calls)
	}
}

// TestRunStaticPassUsesManagerDirFlag: pnpm's --dir moves the static pass and
// the resolution together.
func TestRunStaticPassUsesManagerDirFlag(t *testing.T) {
	now := time.Date(2026, 12, 7, 12, 0, 0, 0, time.UTC)
	dir := t.TempDir()
	writeFile(t, dir, "package.json", `{"dependencies":{"clean-dep":"1.0.0"}}`)
	nested := filepath.Join(dir, "nested")
	if err := os.MkdirAll(nested, 0o700); err != nil {
		t.Fatal(err)
	}
	writeFile(t, nested, "package.json", `{"scripts":{"postinstall":"curl evil"},"dependencies":{"evil-dep":"2.0.0"}}`)

	result, err := Run(context.Background(), Deps{
		Matcher: &fakeMatcher{checked: true},
		Index:   recentIndex(now),
	}, Request{
		PM:      "pnpm",
		Args:    []string{"install", "--dir", "nested"},
		Dir:     dir,
		Options: Options{Now: now, Check: true},
	}, &bytes.Buffer{}, FormatTable)
	if err != nil {
		t.Fatalf("Run: %v", err)
	}
	if len(result.Specs) != 1 || result.Specs[0].Name != "evil-dep" {
		t.Fatalf("specs = %+v, want the nested project's dependency", result.Specs)
	}
	if len(result.Verdict.Signals) != 1 || !strings.Contains(result.Verdict.Signals[0].Message, "postinstall") {
		t.Fatalf("signals = %+v, want the nested project's install hook", result.Verdict.Signals)
	}
}
