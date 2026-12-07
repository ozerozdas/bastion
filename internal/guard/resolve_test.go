package guard

import (
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"
)

// writeFile writes one fixture file into dir.
func writeFile(t *testing.T, dir, name, content string) {
	t.Helper()
	if err := os.WriteFile(filepath.Join(dir, name), []byte(content), 0o600); err != nil {
		t.Fatalf("write %s: %v", name, err)
	}
}

// equalSpecs compares two spec lists, treating nil and empty as equal.
func equalSpecs(a, b []PkgSpec) bool {
	if len(a) != len(b) {
		return false
	}
	for i := range a {
		if a[i] != b[i] {
			return false
		}
	}
	return true
}

// equalStrings compares two string lists, treating nil and empty as equal.
func equalStrings(a, b []string) bool {
	if len(a) != len(b) {
		return false
	}
	for i := range a {
		if a[i] != b[i] {
			return false
		}
	}
	return true
}

func TestResolveNPMArguments(t *testing.T) {
	tests := []struct {
		name           string
		args           []string
		want           []PkgSpec
		wantSource     string
		wantUnres      []string
		wantIncomplete bool
	}{
		{
			name:       "install pinned",
			args:       []string{"install", "left-pad@1.0.0"},
			want:       []PkgSpec{{Ecosystem: EcosystemNPM, Name: "left-pad", Version: "1.0.0"}},
			wantSource: "arguments",
		},
		{
			name:       "install alias",
			args:       []string{"i", "left-pad"},
			want:       []PkgSpec{{Ecosystem: EcosystemNPM, Name: "left-pad"}},
			wantSource: "arguments",
		},
		{
			name:       "add scoped package",
			args:       []string{"add", "@scope/pkg@2.1.0", "--save-dev"},
			want:       []PkgSpec{{Ecosystem: EcosystemNPM, Name: "@scope/pkg", Version: "2.1.0"}},
			wantSource: "arguments",
		},
		{
			name:       "scoped name is lower-cased",
			args:       []string{"install", "@Scope/Pkg"},
			want:       []PkgSpec{{Ecosystem: EcosystemNPM, Name: "@scope/pkg"}},
			wantSource: "arguments",
		},
		{
			name:       "tag leaves the version unpinned",
			args:       []string{"install", "left-pad@latest"},
			want:       []PkgSpec{{Ecosystem: EcosystemNPM, Name: "left-pad"}},
			wantSource: "arguments",
		},
		{
			name:       "range leaves the version unpinned",
			args:       []string{"install", "left-pad@^1.2.0"},
			want:       []PkgSpec{{Ecosystem: EcosystemNPM, Name: "left-pad"}},
			wantSource: "arguments",
		},
		{
			name:       "npm alias resolves the real package",
			args:       []string{"install", "pad@npm:left-pad@1.0.0"},
			want:       []PkgSpec{{Ecosystem: EcosystemNPM, Name: "left-pad", Version: "1.0.0"}},
			wantSource: "arguments",
		},
		{
			name:       "value flag is skipped",
			args:       []string{"install", "--prefix", "/tmp/project", "left-pad"},
			want:       []PkgSpec{{Ecosystem: EcosystemNPM, Name: "left-pad"}},
			wantSource: "arguments",
		},
		{
			name:       "inline value flag is skipped",
			args:       []string{"install", "--registry=https://example.test", "left-pad"},
			want:       []PkgSpec{{Ecosystem: EcosystemNPM, Name: "left-pad"}},
			wantSource: "arguments",
		},
		{
			name:       "boolean global flag before the command",
			args:       []string{"--global", "install", "left-pad"},
			want:       []PkgSpec{{Ecosystem: EcosystemNPM, Name: "left-pad"}},
			wantSource: "arguments",
		},
		{
			name:       "value flag before the command",
			args:       []string{"--prefix", "/tmp/project", "install", "left-pad"},
			want:       []PkgSpec{{Ecosystem: EcosystemNPM, Name: "left-pad"}},
			wantSource: "arguments",
		},
		{
			name:       "duplicate arguments collapse",
			args:       []string{"install", "left-pad@1.0.0", "left-pad@1.0.0"},
			want:       []PkgSpec{{Ecosystem: EcosystemNPM, Name: "left-pad", Version: "1.0.0"}},
			wantSource: "arguments",
		},
		{
			name:           "local path is unresolved",
			args:           []string{"install", "../local-pkg"},
			wantUnres:      []string{"a path that is not a registry package"},
			wantSource:     "arguments",
			wantIncomplete: true,
		},
		{
			name:           "git dependency is unresolved",
			args:           []string{"install", "github:user/repo"},
			wantUnres:      []string{"a dependency that is not a registry package"},
			wantSource:     "arguments",
			wantIncomplete: true,
		},
		{
			name:           "git shorthand is unresolved",
			args:           []string{"install", "user/repo"},
			wantUnres:      []string{"a git shorthand that is not a registry package"},
			wantSource:     "arguments",
			wantIncomplete: true,
		},
		{
			name:           "tarball URL is unresolved",
			args:           []string{"install", "https://example.test/pkg.tgz"},
			wantUnres:      []string{"a dependency that is not a registry package"},
			wantSource:     "arguments",
			wantIncomplete: true,
		},
		{
			name:           "unknown option stops resolution",
			args:           []string{"install", "left-pad", "--mystery-option", "other"},
			want:           []PkgSpec{{Ecosystem: EcosystemNPM, Name: "left-pad"}},
			wantSource:     "arguments",
			wantUnres:      []string{"an option the resolver does not recognize"},
			wantIncomplete: true,
		},
		{
			name: "npm 11 flags are understood",
			args: []string{
				"install",
				"--allow-scripts", "somepkg",
				"--strict-allow-scripts",
				"--dangerously-allow-all-scripts",
				"--allow-git", "root",
				"--cpu", "x64",
				"--os", "linux",
				"--libc", "glibc",
				"--min-release-age", "7",
				"--min-release-age-exclude", "@scope/*",
				"--legacy-bundling",
				"left-pad@1.0.0",
			},
			want:       []PkgSpec{{Ecosystem: EcosystemNPM, Name: "left-pad", Version: "1.0.0"}},
			wantSource: "arguments",
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			got := ResolveNPM(t.TempDir(), tc.args)
			if tc.wantUnres == nil && len(tc.want) == 0 && tc.wantSource == "" {
				// No install command: nothing to resolve.
				if len(got.Specs) != 0 || got.Command != "" || len(got.Unresolved) != 0 {
					t.Fatalf("ResolveNPM = %+v, want an empty resolution", got)
				}
				return
			}
			if got.Source != tc.wantSource {
				t.Fatalf("source = %q, want %q", got.Source, tc.wantSource)
			}
			if !equalSpecs(got.Specs, tc.want) {
				t.Fatalf("specs = %+v, want %+v", got.Specs, tc.want)
			}
			if !equalStrings(got.Unresolved, tc.wantUnres) {
				t.Fatalf("unresolved = %v, want %v", got.Unresolved, tc.wantUnres)
			}
			if got.Incomplete != tc.wantIncomplete {
				t.Fatalf("incomplete = %v, want %v", got.Incomplete, tc.wantIncomplete)
			}
		})
	}
}

func TestResolveNPMNonInstallCommand(t *testing.T) {
	for _, args := range [][]string{
		{"run", "build"},
		{"test"},
		{"publish"},
		{},
	} {
		got := ResolveNPM(t.TempDir(), args)
		if got.Command != "" || len(got.Specs) != 0 || len(got.Unresolved) != 0 {
			t.Fatalf("ResolveNPM(%v) = %+v, want an empty resolution", args, got)
		}
	}
}

func TestResolveNPMFromProject(t *testing.T) {
	const dir = "../../testdata/guard/npm/lock"
	want := []PkgSpec{
		{Ecosystem: EcosystemNPM, Name: "@scope/optional", Version: "2.0.0"},
		{Ecosystem: EcosystemNPM, Name: "dev-only", Version: "0.2.4"},
		{Ecosystem: EcosystemNPM, Name: "every-version", Version: "9.9.9"},
		{Ecosystem: EcosystemNPM, Name: "left-pad", Version: "1.3.0"},
		{Ecosystem: EcosystemNPM, Name: "range-pinned", Version: "1.2.3"},
	}

	for _, args := range [][]string{{"install"}, {"i"}, {"add"}, {"ci"}, {"update"}, {"up"}, {"upgrade"}} {
		t.Run(args[0], func(t *testing.T) {
			got := ResolveNPM(dir, args)
			if got.Source != "package.json" {
				t.Fatalf("source = %q, want package.json", got.Source)
			}
			if !reflect.DeepEqual(got.Specs, want) {
				t.Fatalf("specs = %+v, want %+v", got.Specs, want)
			}
		})
	}
}

func TestResolveNPMFromProjectUsesManifestWithoutLockfile(t *testing.T) {
	dir := t.TempDir()
	manifest := `{"dependencies":{"exact":"1.2.3","range":"^1.0.0","other":"latest"}}`
	writeFile(t, dir, "package.json", manifest)

	got := ResolveNPM(dir, []string{"install"})
	want := []PkgSpec{
		{Ecosystem: EcosystemNPM, Name: "exact", Version: "1.2.3"},
		{Ecosystem: EcosystemNPM, Name: "other"},
		{Ecosystem: EcosystemNPM, Name: "range"},
	}
	if !reflect.DeepEqual(got.Specs, want) {
		t.Fatalf("specs = %+v, want %+v", got.Specs, want)
	}
}

func TestResolveNPMFromProjectMultipleLockedVersions(t *testing.T) {
	dir := t.TempDir()
	writeFile(t, dir, "package.json", `{"dependencies":{"shared":"^2.0.0"}}`)
	writeFile(t, dir, "package-lock.json", `{
	  "lockfileVersion": 3,
	  "packages": {
	    "node_modules/shared": {"version": "2.1.0"},
	    "node_modules/other/node_modules/shared": {"version": "1.9.0"}
	  }
	}`)

	got := ResolveNPM(dir, []string{"ci"})
	want := []PkgSpec{
		{Ecosystem: EcosystemNPM, Name: "shared", Version: "1.9.0"},
		{Ecosystem: EcosystemNPM, Name: "shared", Version: "2.1.0"},
	}
	if !reflect.DeepEqual(got.Specs, want) {
		t.Fatalf("specs = %+v, want %+v", got.Specs, want)
	}
}

func TestResolveNPMFromProjectLockfileV1(t *testing.T) {
	dir := t.TempDir()
	writeFile(t, dir, "package.json", `{"dependencies":{"v1-dep":"^3.0.0"}}`)
	writeFile(t, dir, "package-lock.json", `{
	  "lockfileVersion": 1,
	  "dependencies": {
	    "v1-dep": {"version": "3.4.5", "dependencies": {"nested": {"version": "0.1.0"}}}
	  }
	}`)

	got := ResolveNPM(dir, []string{"install"})
	want := []PkgSpec{
		{Ecosystem: EcosystemNPM, Name: "nested", Version: "0.1.0"},
		{Ecosystem: EcosystemNPM, Name: "v1-dep", Version: "3.4.5"},
	}
	if !reflect.DeepEqual(got.Specs, want) {
		t.Fatalf("specs = %+v, want %+v", got.Specs, want)
	}
}

func TestResolveNPMFromProjectIncludesTransitiveDependencies(t *testing.T) {
	dir := t.TempDir()
	writeFile(t, dir, "package.json", `{"dependencies":{"direct":"^2.0.0"}}`)
	writeFile(t, dir, "package-lock.json", `{
	  "lockfileVersion": 3,
	  "packages": {
	    "node_modules/direct": {"version": "2.0.0"},
	    "node_modules/direct/node_modules/transitive": {"version": "0.1.0"},
	    "node_modules/@scope/transitive": {"version": "1.2.3"},
	    "node_modules/direct/node_modules/@scope/nested": {"version": "4.5.6"}
	  }
	}`)

	want := []PkgSpec{
		{Ecosystem: EcosystemNPM, Name: "@scope/nested", Version: "4.5.6"},
		{Ecosystem: EcosystemNPM, Name: "@scope/transitive", Version: "1.2.3"},
		{Ecosystem: EcosystemNPM, Name: "direct", Version: "2.0.0"},
		{Ecosystem: EcosystemNPM, Name: "transitive", Version: "0.1.0"},
	}
	for _, args := range [][]string{{"ci"}, {"install"}} {
		t.Run(args[0], func(t *testing.T) {
			got := ResolveNPM(dir, args)
			if !reflect.DeepEqual(got.Specs, want) {
				t.Fatalf("specs = %+v, want %+v", got.Specs, want)
			}
		})
	}
}

func TestResolveNPMToleratesMalformedProject(t *testing.T) {
	dir := t.TempDir()
	writeFile(t, dir, "package.json", "{not json")
	writeFile(t, dir, "package-lock.json", "{not json")

	got := ResolveNPM(dir, []string{"install"})
	if len(got.Specs) != 0 || len(got.Unresolved) != 0 {
		t.Fatalf("ResolveNPM = %+v, want an empty resolution for a malformed project", got)
	}
}

func TestExactNPMVersion(t *testing.T) {
	tests := map[string]string{
		"1.2.3":        "1.2.3",
		"v1.2.3":       "1.2.3",
		"=1.2.3":       "1.2.3",
		"1.2.3-beta.1": "1.2.3-beta.1",
		"^1.2.3":       "",
		"~1.2.3":       "",
		"latest":       "",
		"1.2":          "",
		"":             "",
	}
	for input, want := range tests {
		if got := exactNPMVersion(input); got != want {
			t.Fatalf("exactNPMVersion(%q) = %q, want %q", input, got, want)
		}
	}
}

func TestResolveNPMUpdateNamedPackage(t *testing.T) {
	got := ResolveNPM(t.TempDir(), []string{"update", "evil@1.0.0"})
	want := []PkgSpec{{Ecosystem: EcosystemNPM, Name: "evil", Version: "1.0.0"}}
	if got.Command != "update" || !reflect.DeepEqual(got.Specs, want) {
		t.Fatalf("ResolveNPM(update evil@1.0.0) = %+v, want %+v", got, want)
	}
}

func TestResolveNPMExecIsIncomplete(t *testing.T) {
	for _, args := range [][]string{{"exec", "evil"}, {"x", "evil"}} {
		got := ResolveNPM(t.TempDir(), args)
		if !got.Incomplete || len(got.Unresolved) != 1 || len(got.Specs) != 0 {
			t.Fatalf("ResolveNPM(%v) = %+v, want an incomplete resolution with no specs", args, got)
		}
		if strings.Contains(got.Unresolved[0], "evil") {
			t.Fatalf("unresolved reason echoes the argument: %q", got.Unresolved[0])
		}
	}
}

func TestResolveNPMUnknownGlobalOptionIsIncomplete(t *testing.T) {
	got := ResolveNPM(t.TempDir(), []string{"--made-up-flag", "value", "install", "evil@1.0.0"})
	if !got.Incomplete || len(got.Specs) != 0 {
		t.Fatalf("ResolveNPM(unknown option) = %+v, want an incomplete resolution", got)
	}
}
