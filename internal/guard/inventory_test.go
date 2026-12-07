package guard

import (
	"encoding/json"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"
)

const fixtureHome = "../../testdata/guard/home"

func fixtureExtensionRoot() string {
	return filepath.Join(fixtureHome, ".vscode", "extensions")
}

// editorRoot wraps a directory in the editor shape ReadEditors takes.
func editorRoot(path string) EditorRoot {
	return EditorRoot{Editor: EditorVSCode, Path: path}
}

func fixtureMCPPaths() []string {
	return []string{
		filepath.Join(fixtureHome, "claude_desktop_config.json"),
		filepath.Join(fixtureHome, ".mcp.json"),
		filepath.Join(fixtureHome, ".cursor", "mcp.json"),
		filepath.Join(fixtureHome, ".codeium", "windsurf", "mcp_config.json"),
	}
}

func TestReadEditors(t *testing.T) {
	root := fixtureExtensionRoot()
	entries := ReadEditors(editorRoot(root))

	want := []InventoryEntry{
		{Kind: KindExtension, Editor: EditorVSCode, Source: root, Ecosystem: EcosystemVSCode, Name: "clean.ext", Version: "1.2.3", Enabled: boolPtr(true)},
		{Kind: KindExtension, Editor: EditorVSCode, Source: root, Ecosystem: EcosystemVSCode, Name: "disabled.ext", Version: "1.0.0", Enabled: boolPtr(false)},
		{Kind: KindExtension, Editor: EditorVSCode, Source: root, Ecosystem: EcosystemVSCode, Name: "evil.publisher", Version: "2.0.0", Enabled: boolPtr(true)},
	}
	if !reflect.DeepEqual(entries, want) {
		t.Fatalf("entries = %+v, want %+v", entries, want)
	}
}

func TestDefaultEditorRoots(t *testing.T) {
	home := filepath.Join("home", "user")
	want := []EditorRoot{
		{Editor: EditorVSCode, Path: filepath.Join(home, ".vscode", "extensions")},
		{Editor: EditorCursor, Path: filepath.Join(home, ".cursor", "extensions")},
		{Editor: EditorWindsurf, Path: filepath.Join(home, ".windsurf", "extensions")},
		{Editor: EditorVSCodium, Path: filepath.Join(home, ".vscode-oss", "extensions")},
	}
	if roots := DefaultEditorRoots(home); !reflect.DeepEqual(roots, want) {
		t.Fatalf("roots = %+v, want %+v", roots, want)
	}
	if roots := DefaultEditorRoots(""); len(roots) != 0 {
		t.Fatalf("roots = %+v, want none without a home", roots)
	}
}

func TestScanEditorsSkipsMissingRoots(t *testing.T) {
	roots := DefaultEditorRoots(fixtureHome)
	entries, scanned := ScanEditors(roots)

	// Only the editors whose root exists are reported: the fixture home has
	// VS Code and Cursor installed, and no Windsurf or VSCodium directory.
	wantScanned := roots[:2]
	if !reflect.DeepEqual(scanned, wantScanned) {
		t.Fatalf("scanned = %+v, want %+v", scanned, wantScanned)
	}
	if len(entries) != 4 {
		t.Fatalf("entries = %+v, want the three VS Code and one Cursor extension", entries)
	}
	for _, entry := range entries {
		if entry.Editor == "" {
			t.Fatalf("entry %+v has no editor", entry)
		}
	}
	if entries[3].Editor != EditorCursor || entries[3].Name != "cursor.tool" {
		t.Fatalf("entries[3] = %+v, want the Cursor extension", entries[3])
	}
}

func TestScanEditorsEmptyWhenNoRootExists(t *testing.T) {
	entries, scanned := ScanEditors(DefaultEditorRoots(t.TempDir()))
	if len(entries) != 0 || len(scanned) != 0 {
		t.Fatalf("entries = %+v, scanned = %+v, want none", entries, scanned)
	}
}

func TestReadEditorsMissingOrMalformedIsEmpty(t *testing.T) {
	if entries := ReadEditors(editorRoot(filepath.Join(t.TempDir(), "absent"))); len(entries) != 0 {
		t.Fatalf("missing root yielded %+v, want none", entries)
	}
	if entries := ReadEditors(EditorRoot{}); len(entries) != 0 {
		t.Fatalf("empty root yielded %+v, want none", entries)
	}

	root := t.TempDir()
	if err := os.WriteFile(filepath.Join(root, "extensions.json"), []byte("{not json"), 0o600); err != nil {
		t.Fatal(err)
	}
	if entries := ReadEditors(editorRoot(root)); len(entries) != 0 {
		t.Fatalf("malformed extensions.json yielded %+v, want none", entries)
	}
}

func TestReadEditorsFallsBackWhenManifestIsOversized(t *testing.T) {
	root := t.TempDir()
	writeExtensionsJSON(t, root, `[{"identifier":{"id":"pub.ext"},"version":"3.0.0","relativeLocation":"pub.ext-3.0.0"}]`)

	dir := filepath.Join(root, "pub.ext-3.0.0")
	if err := os.MkdirAll(dir, 0o700); err != nil {
		t.Fatal(err)
	}
	giant := strings.Repeat(" ", maxManifestBytes+1)
	if err := os.WriteFile(filepath.Join(dir, "package.json"), []byte(giant), 0o600); err != nil {
		t.Fatal(err)
	}

	entries := ReadEditors(editorRoot(root))
	if len(entries) != 1 {
		t.Fatalf("entries = %+v, want the extensions.json fallback", entries)
	}
	if entries[0].Name != "pub.ext" || entries[0].Version != "3.0.0" {
		t.Fatalf("entry = %+v, want the oversized package.json skipped", entries[0])
	}
}

func TestReadEditorsRejectsEscapingExtensionDir(t *testing.T) {
	base := t.TempDir()
	root := filepath.Join(base, "extensions")
	if err := os.MkdirAll(root, 0o700); err != nil {
		t.Fatal(err)
	}
	writeExtensionsJSON(t, root, `[{"identifier":{"id":"real.ext"},"version":"1.0.0","relativeLocation":"../outside"}]`)

	outside := filepath.Join(base, "outside")
	if err := os.MkdirAll(outside, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(outside, "package.json"),
		[]byte(`{"publisher":"escaped","name":"file","version":"9.9.9"}`), 0o600); err != nil {
		t.Fatal(err)
	}

	entries := ReadEditors(editorRoot(root))
	if len(entries) != 1 || entries[0].Name != "real.ext" || entries[0].Version != "1.0.0" {
		t.Fatalf("entries = %+v, want the identifier fallback and no read outside root", entries)
	}
}

func TestReadEditorsListsDisabledWithState(t *testing.T) {
	root := t.TempDir()
	writeExtensionsJSON(t, root, `[
		{"identifier":{"id":"on.ext"},"version":"1.0.0"},
		{"identifier":{"id":"off.ext"},"version":"1.0.0","disabled":true},
		{"identifier":{"id":"offmeta.ext"},"version":"1.0.0","metadata":{"disabled":true}},
		{"identifier":{"id":"off.enabled"},"version":"1.0.0","enabled":false},
		{"identifier":{"id":"weird"},"version":"1.0.0"}
	]`)

	// A disabled extension is still on disk: it stays in the report with its
	// state, and only an entry without a usable identifier is dropped.
	want := []InventoryEntry{
		{Kind: KindExtension, Editor: EditorVSCode, Source: root, Ecosystem: EcosystemVSCode, Name: "off.enabled", Version: "1.0.0", Enabled: boolPtr(false)},
		{Kind: KindExtension, Editor: EditorVSCode, Source: root, Ecosystem: EcosystemVSCode, Name: "off.ext", Version: "1.0.0", Enabled: boolPtr(false)},
		{Kind: KindExtension, Editor: EditorVSCode, Source: root, Ecosystem: EcosystemVSCode, Name: "offmeta.ext", Version: "1.0.0", Enabled: boolPtr(false)},
		{Kind: KindExtension, Editor: EditorVSCode, Source: root, Ecosystem: EcosystemVSCode, Name: "on.ext", Version: "1.0.0", Enabled: boolPtr(true)},
	}
	if !reflect.DeepEqual(ReadEditors(editorRoot(root)), want) {
		t.Fatalf("entries = %+v, want %+v", ReadEditors(editorRoot(root)), want)
	}
}

// boolPtr is the helper for the *bool enabled state in expected entries.
func boolPtr(v bool) *bool { return &v }

func TestReadMCPServers(t *testing.T) {
	paths := fixtureMCPPaths()
	entries := ReadMCPServers(paths)

	want := []InventoryEntry{
		{Kind: KindMCP, Source: paths[0], Name: "@modelcontextprotocol/server-filesystem", Ecosystem: EcosystemNPM},
		{Kind: KindMCP, Source: paths[0], Name: "local-tool", Unresolved: "unsupported command: mytool"},
		{Kind: KindMCP, Source: paths[1], Name: "mcp-pipx", Ecosystem: EcosystemPyPI, Version: "2.0.0"},
		{Kind: KindMCP, Source: paths[1], Name: "mcp-server-git", Ecosystem: EcosystemPyPI, Version: "1.0.0"},
		{Kind: KindMCP, Source: paths[2], Name: "scratch-mcp", Ecosystem: EcosystemNPM, Version: "0.1.0"},
		{Kind: KindMCP, Source: paths[3], Name: "evil-mcp", Ecosystem: EcosystemNPM, Version: "1.0.0"},
	}
	if !reflect.DeepEqual(entries, want) {
		t.Fatalf("entries = %+v, want %+v", entries, want)
	}
}

func TestReadMCPServersNeverReadsEnv(t *testing.T) {
	paths := fixtureMCPPaths()
	raw, err := os.ReadFile(paths[0])
	if err != nil {
		t.Fatalf("read fixture: %v", err)
	}
	if !strings.Contains(string(raw), "never-read-this-token") {
		t.Fatal("fixture no longer carries an env secret; the test would be vacuous")
	}

	entries := ReadMCPServers(paths)
	encoded, err := json.Marshal(entries)
	if err != nil {
		t.Fatalf("encode entries: %v", err)
	}
	if strings.Contains(string(encoded), "never-read-this-token") {
		t.Fatalf("inventory leaked an env value: %s", encoded)
	}
}

func TestReadMCPServersMissingOrMalformedIsEmpty(t *testing.T) {
	if entries := ReadMCPServers([]string{filepath.Join(t.TempDir(), "absent.json")}); len(entries) != 0 {
		t.Fatalf("missing config yielded %+v, want none", entries)
	}

	path := filepath.Join(t.TempDir(), "mcp.json")
	if err := os.WriteFile(path, []byte(`{"mcpServers": `), 0o600); err != nil {
		t.Fatal(err)
	}
	if entries := ReadMCPServers([]string{"", path}); len(entries) != 0 {
		t.Fatalf("malformed config yielded %+v, want none", entries)
	}
}

func TestResolveCommand(t *testing.T) {
	tests := []struct {
		name    string
		command string
		args    []string
		want    PkgSpec
		wantErr bool
	}{
		{
			name:    "npx with yes",
			command: "npx",
			args:    []string{"-y", "pkg"},
			want:    PkgSpec{Ecosystem: EcosystemNPM, Name: "pkg"},
		},
		{
			name:    "npx pinned",
			command: "npx",
			args:    []string{"pkg@1.2.3"},
			want:    PkgSpec{Ecosystem: EcosystemNPM, Name: "pkg", Version: "1.2.3"},
		},
		{
			name:    "npx scoped pinned",
			command: "npx",
			args:    []string{"@scope/pkg@1.2.3"},
			want:    PkgSpec{Ecosystem: EcosystemNPM, Name: "@scope/pkg", Version: "1.2.3"},
		},
		{
			name:    "npx scoped unpinned",
			command: "npx",
			args:    []string{"@scope/pkg"},
			want:    PkgSpec{Ecosystem: EcosystemNPM, Name: "@scope/pkg"},
		},
		{
			name:    "npx package flag wins over binary",
			command: "npx",
			args:    []string{"-p", "@scope/pkg@1.2.3", "some-bin"},
			want:    PkgSpec{Ecosystem: EcosystemNPM, Name: "@scope/pkg", Version: "1.2.3"},
		},
		{
			name:    "npx inline package flag",
			command: "npx",
			args:    []string{"--package=pkg@2.0.0", "bin"},
			want:    PkgSpec{Ecosystem: EcosystemNPM, Name: "pkg", Version: "2.0.0"},
		},
		{
			name:    "npx registry value is not the package",
			command: "npx",
			args:    []string{"-y", "--registry", "https://registry.example", "pkg"},
			want:    PkgSpec{Ecosystem: EcosystemNPM, Name: "pkg"},
		},
		{
			name:    "npx inline registry value is not the package",
			command: "npx",
			args:    []string{"--registry=https://registry.example", "pkg@1.0.0"},
			want:    PkgSpec{Ecosystem: EcosystemNPM, Name: "pkg", Version: "1.0.0"},
		},
		{
			name:    "npx unknown option is unresolved rather than guessed",
			command: "npx",
			args:    []string{"--token", "sup3r-secret", "pkg"},
			wantErr: true,
		},
		{
			name:    "npx inline unknown option is unresolved",
			command: "npx",
			args:    []string{"--token=sup3r-secret", "pkg"},
			wantErr: true,
		},
		{
			name:    "npx program arguments after the package are ignored",
			command: "npx",
			args:    []string{"-y", "pkg@1.2.3", "--token", "sup3r-secret"},
			want:    PkgSpec{Ecosystem: EcosystemNPM, Name: "pkg", Version: "1.2.3"},
		},
		{
			name:    "npx option terminator",
			command: "npx",
			args:    []string{"--", "pkg@1.0.0"},
			want:    PkgSpec{Ecosystem: EcosystemNPM, Name: "pkg", Version: "1.0.0"},
		},
		{
			name:    "npx unknown short option is unresolved",
			command: "npx",
			args:    []string{"-Z", "pkg"},
			wantErr: true,
		},
		{
			name:    "uvx unknown option is unresolved",
			command: "uvx",
			args:    []string{"--token", "sup3r-secret", "pkg"},
			wantErr: true,
		},
		{
			name:    "absolute npx still resolves",
			command: "/opt/homebrew/bin/npx",
			args:    []string{"pkg"},
			want:    PkgSpec{Ecosystem: EcosystemNPM, Name: "pkg"},
		},
		{
			name:    "bunx",
			command: "bunx",
			args:    []string{"pkg@0.1.0"},
			want:    PkgSpec{Ecosystem: EcosystemNPM, Name: "pkg", Version: "0.1.0"},
		},
		{
			name:    "uvx exact pin",
			command: "uvx",
			args:    []string{"mcp-server-git==1.0.0"},
			want:    PkgSpec{Ecosystem: EcosystemPyPI, Name: "mcp-server-git", Version: "1.0.0"},
		},
		{
			name:    "uvx at pin",
			command: "uvx",
			args:    []string{"mcp-server-git@1.0.0"},
			want:    PkgSpec{Ecosystem: EcosystemPyPI, Name: "mcp-server-git", Version: "1.0.0"},
		},
		{
			name:    "uvx extras are dropped",
			command: "uvx",
			args:    []string{"pkg[cli]==2.0.0"},
			want:    PkgSpec{Ecosystem: EcosystemPyPI, Name: "pkg", Version: "2.0.0"},
		},
		{
			name:    "uvx range stays unpinned",
			command: "uvx",
			args:    []string{"pkg>=1.0"},
			want:    PkgSpec{Ecosystem: EcosystemPyPI, Name: "pkg"},
		},
		{
			name:    "uvx from flag wins",
			command: "uvx",
			args:    []string{"--from", "pkg==1.0.0", "binary"},
			want:    PkgSpec{Ecosystem: EcosystemPyPI, Name: "pkg", Version: "1.0.0"},
		},
		{
			name:    "pipx run",
			command: "pipx",
			args:    []string{"run", "pkg@2.0.0"},
			want:    PkgSpec{Ecosystem: EcosystemPyPI, Name: "pkg", Version: "2.0.0"},
		},
		{
			name:    "pipx install is not resolved",
			command: "pipx",
			args:    []string{"install", "pkg"},
			wantErr: true,
		},
		{
			name:    "bare tool is unresolved",
			command: "/usr/local/bin/tool",
			args:    []string{"--stdio"},
			wantErr: true,
		},
		{
			name:    "go module path is unresolved",
			command: "example.com/mod/cmd",
			wantErr: true,
		},
		{
			name:    "no command",
			command: "",
			wantErr: true,
		},
		{
			name:    "npx without a package",
			command: "npx",
			args:    []string{"-y"},
			wantErr: true,
		},
		{
			name:    "several package flags are ambiguous",
			command: "npx",
			args:    []string{"-p", "a", "-p", "b"},
			wantErr: true,
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			spec, reason := resolveCommand(tc.command, tc.args)
			if tc.wantErr {
				if reason == "" {
					t.Fatalf("resolved %+v, want unresolved", spec)
				}
				return
			}
			if reason != "" {
				t.Fatalf("reason = %q, want a resolved spec", reason)
			}
			if spec != tc.want {
				t.Fatalf("spec = %+v, want %+v", spec, tc.want)
			}
		})
	}
}

func TestResolveCommandNeverEchoesArguments(t *testing.T) {
	const token = "sup3r-secret-token"
	cases := []struct {
		command string
		args    []string
	}{
		{command: "npx", args: []string{"--token", token, "pkg"}},
		{command: "npx", args: []string{"--token=" + token, "pkg"}},
		{command: "npx", args: []string{"--registry", token, "pkg"}},
		{command: "uvx", args: []string{"--flag", token, "pkg"}},
	}
	for _, tc := range cases {
		spec, reason := resolveCommand(tc.command, tc.args)
		if strings.Contains(reason, token) {
			t.Fatalf("%s echoed an argument value in the reason %q", tc.command, reason)
		}
		if strings.Contains(spec.Name, token) || strings.Contains(spec.Version, token) {
			t.Fatalf("%s resolved an argument value as the package: %+v", tc.command, spec)
		}
	}
}

// writeExtensionsJSON writes a fixture extensions.json.
func writeExtensionsJSON(t *testing.T, root, body string) {
	t.Helper()
	if err := os.WriteFile(filepath.Join(root, "extensions.json"), []byte(body), 0o600); err != nil {
		t.Fatalf("write extensions.json: %v", err)
	}
}
