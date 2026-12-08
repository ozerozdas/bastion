package guard

import (
	"encoding/json"
	"os"
	"reflect"
	"strings"
	"testing"
)

// TestResolveManagedArguments covers each manager's own command and option
// grammar: what installs, what only configures, and what the manager refuses
// to resolve exactly.
func TestResolveManagedArguments(t *testing.T) {
	tests := []struct {
		name           string
		pm             string
		args           []string
		want           []PkgSpec
		wantSource     string
		wantUnres      []string
		wantIncomplete bool
	}{
		{
			name:       "pnpm add pinned",
			pm:         "pnpm",
			args:       []string{"add", "left-pad@1.0.0"},
			want:       []PkgSpec{{Ecosystem: EcosystemNPM, Name: "left-pad", Version: "1.0.0"}},
			wantSource: "arguments",
		},
		{
			name:       "pnpm update",
			pm:         "pnpm",
			args:       []string{"update", "evil@1.0.0"},
			want:       []PkgSpec{{Ecosystem: EcosystemNPM, Name: "evil", Version: "1.0.0"}},
			wantSource: "arguments",
		},
		{
			name:       "pnpm allow-build value is checked",
			pm:         "pnpm",
			args:       []string{"add", "-g", "--allow-build", "evil@1.0.0"},
			want:       []PkgSpec{{Ecosystem: EcosystemNPM, Name: "evil", Version: "1.0.0"}},
			wantSource: "arguments",
		},
		{
			name:       "pnpm inline allow-build list is checked",
			pm:         "pnpm",
			args:       []string{"add", "--allow-build=evil,other@1.0.0", "left-pad"},
			want:       []PkgSpec{{Ecosystem: EcosystemNPM, Name: "evil"}, {Ecosystem: EcosystemNPM, Name: "left-pad"}, {Ecosystem: EcosystemNPM, Name: "other", Version: "1.0.0"}},
			wantSource: "arguments",
		},
		{
			name:       "pnpm dlx pinned",
			pm:         "pnpm",
			args:       []string{"dlx", "left-pad@1.0.0"},
			want:       []PkgSpec{{Ecosystem: EcosystemNPM, Name: "left-pad", Version: "1.0.0"}},
			wantSource: "arguments",
		},
		{
			name:           "pnpm dlx unknown option",
			pm:             "pnpm",
			args:           []string{"dlx", "--mystery", "left-pad"},
			wantUnres:      []string{"unknown option"},
			wantIncomplete: true,
		},
		{
			name:       "pnpm remove proceeds",
			pm:         "pnpm",
			args:       []string{"remove", "left-pad"},
			wantSource: "",
		},
		{
			name:       "pnpm recursive add names a package",
			pm:         "pnpm",
			args:       []string{"recursive", "add", "evil@1.0.0"},
			want:       []PkgSpec{{Ecosystem: EcosystemNPM, Name: "evil", Version: "1.0.0"}},
			wantSource: "arguments",
		},
		{
			name:       "pnpm create is create-<name>",
			pm:         "pnpm",
			args:       []string{"create", "vite@5.0.0"},
			want:       []PkgSpec{{Ecosystem: EcosystemNPM, Name: "create-vite", Version: "5.0.0"}},
			wantSource: "arguments",
		},
		{
			name:       "pnpm run proceeds",
			pm:         "pnpm",
			args:       []string{"run", "build"},
			wantSource: "",
		},
		{
			name:           "pnpm path dependency is unresolved",
			pm:             "pnpm",
			args:           []string{"add", "file:../local"},
			wantUnres:      []string{"a dependency that is not a registry package"},
			wantSource:     "arguments",
			wantIncomplete: true,
		},
		{
			name:       "pnpm unknown option before command",
			pm:         "pnpm",
			args:       []string{"--mystery", "value", "add", "evil@1.0.0"},
			wantUnres:  []string{"a pnpm option before the command is not recognized"},
			wantSource: "",
			// The command itself is not found, so nothing resolves.
			wantIncomplete: true,
		},
		{
			name:       "yarn add dev",
			pm:         "yarn",
			args:       []string{"add", "-D", "left-pad@1.0.0"},
			want:       []PkgSpec{{Ecosystem: EcosystemNPM, Name: "left-pad", Version: "1.0.0"}},
			wantSource: "arguments",
		},
		{
			name:       "yarn npm protocol pin",
			pm:         "yarn",
			args:       []string{"add", "left-pad@npm:1.2.3"},
			want:       []PkgSpec{{Ecosystem: EcosystemNPM, Name: "left-pad", Version: "1.2.3"}},
			wantSource: "arguments",
		},
		{
			name:       "yarn dlx pinned",
			pm:         "yarn",
			args:       []string{"dlx", "left-pad@1.0.0"},
			want:       []PkgSpec{{Ecosystem: EcosystemNPM, Name: "left-pad", Version: "1.0.0"}},
			wantSource: "arguments",
		},
		{
			name:       "yarn global add pinned",
			pm:         "yarn",
			args:       []string{"global", "add", "left-pad@1.0.0"},
			want:       []PkgSpec{{Ecosystem: EcosystemNPM, Name: "left-pad", Version: "1.0.0"}},
			wantSource: "arguments",
		},
		{
			name:       "yarn workspace add names a package",
			pm:         "yarn",
			args:       []string{"workspace", "app", "add", "evil@1.0.0"},
			want:       []PkgSpec{{Ecosystem: EcosystemNPM, Name: "evil", Version: "1.0.0"}},
			wantSource: "arguments",
		},
		{
			name:       "yarn workspaces foreach add names a package",
			pm:         "yarn",
			args:       []string{"workspaces", "foreach", "--all", "add", "evil@1.0.0"},
			want:       []PkgSpec{{Ecosystem: EcosystemNPM, Name: "evil", Version: "1.0.0"}},
			wantSource: "arguments",
		},
		{
			name:       "yarn create scoped initializer",
			pm:         "yarn",
			args:       []string{"create", "@acme/tool"},
			want:       []PkgSpec{{Ecosystem: EcosystemNPM, Name: "@acme/create-tool"}},
			wantSource: "arguments",
		},
		{
			name:       "yarn create bare scoped initializer",
			pm:         "yarn",
			args:       []string{"create", "@acme"},
			want:       []PkgSpec{{Ecosystem: EcosystemNPM, Name: "@acme/create"}},
			wantSource: "arguments",
		},
		{
			name:       "yarn global remove proceeds",
			pm:         "yarn",
			args:       []string{"global", "remove", "left-pad"},
			wantSource: "",
		},
		{
			name:           "yarn global unknown is incomplete",
			pm:             "yarn",
			args:           []string{"global", "frobnicate"},
			wantUnres:      []string{"yarn global frobnicate is not checked by the guard"},
			wantIncomplete: true,
		},
		{
			name:           "yarn workspace dependency is unresolved",
			pm:             "yarn",
			args:           []string{"add", "@scope/pkg@workspace:*"},
			wantUnres:      []string{"a dependency that is not a registry package"},
			wantSource:     "arguments",
			wantIncomplete: true,
		},
		{
			name:       "bun add pinned",
			pm:         "bun",
			args:       []string{"add", "left-pad@1.0.0"},
			want:       []PkgSpec{{Ecosystem: EcosystemNPM, Name: "left-pad", Version: "1.0.0"}},
			wantSource: "arguments",
		},
		{
			name:       "bun offline fetch",
			pm:         "bun",
			args:       []string{"--offline", "x", "evil@1.0.0"},
			want:       []PkgSpec{{Ecosystem: EcosystemNPM, Name: "evil", Version: "1.0.0"}},
			wantSource: "arguments",
		},
		{
			name:       "bun add alias a",
			pm:         "bun",
			args:       []string{"a", "-d", "left-pad@1.0.0"},
			want:       []PkgSpec{{Ecosystem: EcosystemNPM, Name: "left-pad", Version: "1.0.0"}},
			wantSource: "arguments",
		},
		{
			name:       "bun update",
			pm:         "bun",
			args:       []string{"update", "evil@1.0.0"},
			want:       []PkgSpec{{Ecosystem: EcosystemNPM, Name: "evil", Version: "1.0.0"}},
			wantSource: "arguments",
		},
		{
			name:       "bun trust names a package",
			pm:         "bun",
			args:       []string{"add", "--trust", "evil@1.0.0"},
			want:       []PkgSpec{{Ecosystem: EcosystemNPM, Name: "evil", Version: "1.0.0"}},
			wantSource: "arguments",
		},
		{
			name:       "bun x pinned",
			pm:         "bun",
			args:       []string{"x", "left-pad@1.0.0"},
			want:       []PkgSpec{{Ecosystem: EcosystemNPM, Name: "left-pad", Version: "1.0.0"}},
			wantSource: "arguments",
		},
		{
			name:       "bun create names create-<name>",
			pm:         "bun",
			args:       []string{"create", "vite"},
			want:       []PkgSpec{{Ecosystem: EcosystemNPM, Name: "create-vite"}},
			wantSource: "arguments",
		},
		{
			name:       "bun init scaffolds locally",
			pm:         "bun",
			args:       []string{"init", "-y"},
			wantSource: "",
		},
		{
			name:       "bun --version is not an install",
			pm:         "bun",
			args:       []string{"--version"},
			wantSource: "",
		},
		{
			name:       "bun bare command installs the project",
			pm:         "bun",
			args:       nil,
			wantSource: "",
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			dir := t.TempDir()
			got := Resolve(tc.pm, dir, tc.args)
			if tc.wantSource == "" && len(tc.want) == 0 && tc.wantUnres == nil {
				if len(got.Specs) != 0 {
					t.Fatalf("Resolve(%s, %v) = %+v, want no specs", tc.pm, tc.args, got)
				}
				if tc.name == "pnpm remove proceeds" || tc.name == "pnpm run proceeds" ||
					tc.name == "yarn global remove proceeds" {
					if got.Command != "" || got.Incomplete {
						t.Fatalf("a non-install command resolved %+v", got)
					}
				}
				return
			}
			if got.Source != tc.wantSource {
				t.Fatalf("source = %q, want %q (%+v)", got.Source, tc.wantSource, got)
			}
			if !equalSpecs(got.Specs, tc.want) {
				t.Fatalf("specs = %+v, want %+v", got.Specs, tc.want)
			}
			if !equalStrings(got.Unresolved, tc.wantUnres) {
				t.Fatalf("unresolved = %v, want %v", got.Unresolved, tc.wantUnres)
			}
			if got.Incomplete != tc.wantIncomplete {
				t.Fatalf("incomplete = %v, want %v (%+v)", got.Incomplete, tc.wantIncomplete, got)
			}
		})
	}
}

// TestResolveManagedUnknownSubcommandIsIncomplete closes the bypass where an
// unrecognized subcommand was forwarded unchecked. `pnpm create` and its
// relatives fetch a package, so an unknown subcommand may too; only the explicit
// non-install allowlist proceeds.
func TestResolveManagedUnknownSubcommandIsIncomplete(t *testing.T) {
	incomplete := []struct {
		pm   string
		args []string
	}{
		{"pnpm", []string{"frobnicate"}},
		{"yarn", []string{"frobnicate"}},
		{"bun", []string{"frobnicate"}},
		{"yarn", []string{"workspace"}},
		{"yarn", []string{"workspace", "app"}},
		{"yarn", []string{"workspaces"}},
		{"yarn", []string{"workspaces", "foreach"}},
		{"yarn", []string{"workspaces", "foreach", "--mystery", "run", "build"}},
		{"yarn", []string{"workspaces", "frobnicate"}},
		{"pnpm", []string{"create", "./template"}},
		{"pnpm", []string{"create", "--mystery", "vite"}},
	}
	for _, tc := range incomplete {
		got := Resolve(tc.pm, t.TempDir(), tc.args)
		if !got.Incomplete || len(got.Unresolved) == 0 || len(got.Specs) != 0 {
			t.Fatalf("Resolve(%s, %v) = %+v, want an incomplete resolution", tc.pm, tc.args, got)
		}
	}

	proceed := []struct {
		pm   string
		args []string
	}{
		{"pnpm", []string{"run", "build"}},
		{"pnpm", []string{"test"}},
		{"yarn", []string{"workspace", "app", "run", "build"}},
		{"yarn", []string{"workspaces", "foreach", "-p", "run", "build"}},
		{"yarn", []string{"workspaces", "info"}},
		{"bun", []string{"init", "-y"}},
	}
	for _, tc := range proceed {
		got := Resolve(tc.pm, t.TempDir(), tc.args)
		if got.Incomplete || len(got.Specs) != 0 || len(got.Unresolved) != 0 {
			t.Fatalf("Resolve(%s, %v) = %+v, want nothing to check", tc.pm, tc.args, got)
		}
	}
}

// TestResolvePMFromProject reads each fixture lockfile for the full transitive
// set, plus the manifest dependency the lockfile does not pin.
func TestResolvePMFromProject(t *testing.T) {
	tests := []struct {
		pm    string
		dir   string
		args  [][]string
		want  []PkgSpec
		extra []PkgSpec
	}{
		{
			pm:  "pnpm",
			dir: "../../testdata/guard/pnpm/lock",
			args: [][]string{
				{"install"}, {"i"}, {"add"}, {"update"}, {"up"}, {"upgrade"},
				{"-r", "install"}, {"--recursive", "install"},
				{"recursive", "install"}, {"m", "install"}, {"multi", "install"},
			},
			want: []PkgSpec{
				{Ecosystem: EcosystemNPM, Name: "@scope/nested", Version: "4.5.6"},
				{Ecosystem: EcosystemNPM, Name: "direct", Version: "2.0.0"},
				{Ecosystem: EcosystemNPM, Name: "evil-dep", Version: "6.6.6"},
				{Ecosystem: EcosystemNPM, Name: "manifest-only", Version: "0.3.0"},
				{Ecosystem: EcosystemNPM, Name: "peer-suffixed", Version: "1.2.3"},
				{Ecosystem: EcosystemNPM, Name: "transitive", Version: "0.1.0"},
				{Ecosystem: EcosystemNPM, Name: "unpinned-range"},
			},
		},
		{
			pm:  "yarn",
			dir: "../../testdata/guard/yarn/lock",
			args: [][]string{
				{"install"}, {"add"}, {"up"}, {"upgrade"},
			},
			want: []PkgSpec{
				{Ecosystem: EcosystemNPM, Name: "@scope/nested", Version: "4.5.6"},
				{Ecosystem: EcosystemNPM, Name: "direct", Version: "2.0.0"},
				{Ecosystem: EcosystemNPM, Name: "evil-dep", Version: "6.6.6"},
				{Ecosystem: EcosystemNPM, Name: "manifest-only", Version: "0.3.0"},
				{Ecosystem: EcosystemNPM, Name: "transitive", Version: "0.1.0"},
				{Ecosystem: EcosystemNPM, Name: "unpinned-range"},
			},
		},
		{
			pm:  "bun",
			dir: "../../testdata/guard/bun/lock",
			args: [][]string{
				{"install"}, {"i"}, {"add"}, {"update"},
				{"ci"}, {"install", "--offline"}, {"install", "--filter", "app"},
			},
			want: []PkgSpec{
				{Ecosystem: EcosystemNPM, Name: "@scope/nested", Version: "4.5.6"},
				{Ecosystem: EcosystemNPM, Name: "direct", Version: "2.0.0"},
				{Ecosystem: EcosystemNPM, Name: "evil-dep", Version: "6.6.6"},
				{Ecosystem: EcosystemNPM, Name: "manifest-only", Version: "0.3.0"},
				{Ecosystem: EcosystemNPM, Name: "transitive", Version: "0.1.0"},
			},
		},
	}

	for _, tc := range tests {
		for _, args := range tc.args {
			t.Run(tc.pm+" "+strings.Join(args, " "), func(t *testing.T) {
				got := Resolve(tc.pm, tc.dir, args)
				if got.Source != "package.json" {
					t.Fatalf("source = %q, want package.json", got.Source)
				}
				if !reflect.DeepEqual(got.Specs, tc.want) {
					t.Fatalf("specs = %+v, want %+v", got.Specs, tc.want)
				}
				if got.Incomplete {
					t.Fatalf("resolution is incomplete for a project with a lockfile: %+v", got)
				}
			})
		}
	}
}

// TestResolvePMLockfileMissingIsIncomplete: without a lockfile the manifest
// still names packages, but the transitive set is invisible, so the resolution
// must say so.
func TestResolvePMLockfileMissingIsIncomplete(t *testing.T) {
	for _, pm := range []string{"pnpm", "yarn", "bun"} {
		t.Run(pm, func(t *testing.T) {
			dir := t.TempDir()
			writeFile(t, dir, "package.json", `{"dependencies":{"exact":"1.2.3","range":"^1.0.0"}}`)

			got := Resolve(pm, dir, []string{"install"})
			want := []PkgSpec{
				{Ecosystem: EcosystemNPM, Name: "exact", Version: "1.2.3"},
				{Ecosystem: EcosystemNPM, Name: "range"},
			}
			if !reflect.DeepEqual(got.Specs, want) {
				t.Fatalf("specs = %+v, want %+v", got.Specs, want)
			}
			if !got.Incomplete || len(got.Unresolved) != 1 {
				t.Fatalf("resolution = %+v, want incomplete with one reason", got)
			}
			if !strings.Contains(got.Unresolved[0], "lockfile") {
				t.Fatalf("reason = %q, want it to name the lockfile", got.Unresolved[0])
			}
		})
	}
}

// TestResolvePMEmptyProjectIsNotIncomplete: a bare install in a directory with
// no manifest installs nothing, so it must not warn.
func TestResolvePMEmptyProjectIsNotIncomplete(t *testing.T) {
	for _, pm := range []string{"pnpm", "yarn", "bun"} {
		got := Resolve(pm, t.TempDir(), []string{"install"})
		if got.Incomplete || len(got.Specs) != 0 {
			t.Fatalf("%s empty project = %+v, want nothing and no warning", pm, got)
		}
	}
}

// TestResolvePMGlobalInstallNeverUsesProject mirrors npm's rule for the other
// managers: a bare global install never reads the working directory.
func TestResolvePMGlobalInstallNeverUsesProject(t *testing.T) {
	dir := t.TempDir()
	writeFile(t, dir, "package.json", `{"dependencies":{"project-dep":"1.0.0"}}`)

	tests := []struct {
		pm   string
		args []string
	}{
		{"pnpm", []string{"add", "-g"}},
		{"pnpm", []string{"-g", "add"}},
		{"pnpm", []string{"add", "--global"}},
		{"yarn", []string{"global", "add"}},
		{"yarn", []string{"add", "-g"}},
		{"bun", []string{"add", "-g"}},
		{"bun", []string{"-g", "install"}},
	}
	for _, tc := range tests {
		t.Run(tc.pm+" "+strings.Join(tc.args, " "), func(t *testing.T) {
			got := Resolve(tc.pm, dir, tc.args)
			if len(got.Specs) != 0 || got.Incomplete {
				t.Fatalf("a bare global install resolved %+v", got)
			}
		})
	}

	// A global install that names a package checks that package only.
	got := Resolve("pnpm", dir, []string{"add", "-g", "evil@1.0.0"})
	want := []PkgSpec{{Ecosystem: EcosystemNPM, Name: "evil", Version: "1.0.0"}}
	if !reflect.DeepEqual(got.Specs, want) {
		t.Fatalf("specs = %+v, want %+v", got.Specs, want)
	}
}

// TestResolvePMUsesProjectDirFlag: --dir/--cwd moves the project the manifest
// and lockfile are read from.
func TestResolvePMUsesProjectDirFlag(t *testing.T) {
	cwd := t.TempDir()
	writeFile(t, cwd, "package.json", `{"dependencies":{"clean-dep":"1.0.0"}}`)
	nested := cwd + "/nested"
	if err := os.MkdirAll(nested, 0o700); err != nil {
		t.Fatal(err)
	}
	writeFile(t, nested, "package.json", `{"dependencies":{"evil-dep":"2.0.0"}}`)

	tests := []struct {
		pm   string
		args []string
	}{
		{"pnpm", []string{"install", "--dir", "nested"}},
		{"pnpm", []string{"install", "--dir=nested"}},
		{"pnpm", []string{"install", "-C", "nested"}},
		{"yarn", []string{"install", "--cwd", "nested"}},
		{"bun", []string{"install", "--cwd", "nested"}},
	}
	for _, tc := range tests {
		t.Run(tc.pm+" "+strings.Join(tc.args, " "), func(t *testing.T) {
			got := Resolve(tc.pm, cwd, tc.args)
			// The nested project has no lockfile, so its dependency is
			// resolved from the manifest and the resolution is incomplete.
			want := []PkgSpec{{Ecosystem: EcosystemNPM, Name: "evil-dep", Version: "2.0.0"}}
			if !reflect.DeepEqual(got.Specs, want) {
				t.Fatalf("specs = %+v, want the nested project %+v", got.Specs, want)
			}
			for _, spec := range got.Specs {
				if spec.Name == "clean-dep" {
					t.Fatalf("the working directory's project was read: %+v", got.Specs)
				}
			}
		})
	}
}

// TestParsePNPMLockVersions pins both key formats pnpm has used and the peer
// suffix it adds, so a future pnpm release that changes one is a test failure
// rather than a silent gap.
func TestParsePNPMLockVersions(t *testing.T) {
	data := []byte(`lockfileVersion: '6.0'
packages:
  /left-pad/1.3.0:
    resolution: {integrity: sha512-x}
  /@scope/pkg/2.0.0_react@18.2.0:
    resolution: {integrity: sha512-y}
`)
	pins, ok := parsePNPMLock(data)
	if !ok {
		t.Fatal("parsePNPMLock reported the v6 lockfile unreadable")
	}
	want := map[string][]string{"left-pad": {"1.3.0"}, "@scope/pkg": {"2.0.0"}}
	if !reflect.DeepEqual(pins, want) {
		t.Fatalf("pins = %+v, want %+v", pins, want)
	}
}

// TestParseYarnLockClassic reads the v1 format, where the version line has no
// colon.
func TestParseYarnLockClassic(t *testing.T) {
	dir := t.TempDir()
	writeFile(t, dir, "package.json", `{"dependencies":{"left-pad":"^1.0.0"}}`)
	writeFile(t, dir, "yarn.lock", `# yarn lockfile v1

"left-pad@^1.0.0":
  version "1.3.0"
  resolved "https://registry.yarnpkg.com/left-pad/-/left-pad-1.3.0.tgz#abc"

"@scope/pkg@^2.0.0", "@scope/pkg@~2.0.0":
  version "2.1.4"
  resolved "https://registry.yarnpkg.com/@scope/pkg/-/pkg-2.1.4.tgz"

"tool@github:user/repo#abc":
  version "1.0.0"
  resolved "https://codeload.github.com/user/repo/tar.gz/abc"
`)

	got := Resolve("yarn", dir, []string{"install"})
	want := []PkgSpec{
		{Ecosystem: EcosystemNPM, Name: "@scope/pkg", Version: "2.1.4"},
		{Ecosystem: EcosystemNPM, Name: "left-pad", Version: "1.3.0"},
	}
	if !reflect.DeepEqual(got.Specs, want) {
		t.Fatalf("specs = %+v, want %+v", got.Specs, want)
	}
	// The git selector is not a registry pin; it is left out rather than
	// guessed, and the manifest still names left-pad.
	for _, spec := range got.Specs {
		if spec.Name == "tool" {
			t.Fatalf("a git selector was pinned as a registry package: %+v", got.Specs)
		}
	}
}

// TestResolveBunLockbIsNotParsed: only the text lockfile is read; the binary
// bun.lockb next to a manifest leaves the transitive set unchecked.
func TestResolveBunLockbIsNotParsed(t *testing.T) {
	dir := t.TempDir()
	writeFile(t, dir, "package.json", `{"dependencies":{"direct":"2.0.0"}}`)
	writeFile(t, dir, "bun.lockb", "\x00\x01binary")

	got := Resolve("bun", dir, []string{"install"})
	want := []PkgSpec{{Ecosystem: EcosystemNPM, Name: "direct", Version: "2.0.0"}}
	if !reflect.DeepEqual(got.Specs, want) {
		t.Fatalf("specs = %+v, want %+v", got.Specs, want)
	}
	if !got.Incomplete {
		t.Fatalf("resolution = %+v, want incomplete for a binary-only lockfile", got)
	}
}

// TestStripJSONC checks the normalizer on the shapes bun.lock actually has,
// including a comment marker inside a string.
func TestStripJSONC(t *testing.T) {
	in := []byte(`{
  // a line comment
  "url": "https://example.test//pkg", /* block */
  "list": [1, 2,],
}`)
	var out struct {
		URL  string `json:"url"`
		List []int  `json:"list"`
	}
	if err := json.Unmarshal(stripJSONC(in), &out); err != nil {
		t.Fatalf("stripJSONC output is not JSON: %v\n%s", err, stripJSONC(in))
	}
	if out.URL != "https://example.test//pkg" {
		t.Fatalf("url = %q, want the string untouched", out.URL)
	}
	if !reflect.DeepEqual(out.List, []int{1, 2}) {
		t.Fatalf("list = %v, want [1 2]", out.List)
	}
}
