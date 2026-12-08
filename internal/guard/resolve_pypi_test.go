package guard

import (
	"bytes"
	"context"
	"errors"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/ozerozdas/bastion/internal/malwaredb"
)

// pyPISpecs is a shorthand for the expected package list of a Python
// resolution.
func pyPISpecs(pairs ...string) []PkgSpec {
	specs := make([]PkgSpec, 0, len(pairs)/2)
	for i := 0; i+1 < len(pairs); i += 2 {
		specs = append(specs, PkgSpec{Ecosystem: EcosystemPyPI, Name: pairs[i], Version: pairs[i+1]})
	}
	return specs
}

func TestResolvePipArguments(t *testing.T) {
	dir := t.TempDir()
	tests := []struct {
		name           string
		args           []string
		want           []PkgSpec
		wantUnres      []string
		wantIncomplete bool
		wantSignals    int
	}{
		{
			name: "pinned install",
			args: []string{"install", "requests==2.31.0"},
			want: pyPISpecs("requests", "2.31.0"),
		},
		{
			name: "arbitrary equality is a pin",
			args: []string{"install", "deep-pkg===8.8.8"},
			want: pyPISpecs("deep-pkg", "8.8.8"),
		},
		{
			name: "unpinned install",
			args: []string{"install", "requests"},
			want: pyPISpecs("requests", ""),
		},
		{
			name: "range leaves the name only",
			args: []string{"install", "requests>=2,<3"},
			want: pyPISpecs("requests", ""),
		},
		{
			name: "extras keep an exact pin",
			args: []string{"install", "requests[socks]==2.31.0"},
			want: pyPISpecs("requests", "2.31.0"),
		},
		{
			name: "marker is ignored",
			args: []string{"install", "requests==2.31.0 ; python_version >= '3.9'"},
			want: pyPISpecs("requests", "2.31.0"),
		},
		{
			name: "PEP 503 name normalization",
			args: []string{"install", "Evil_Pkg==1.0.0"},
			want: pyPISpecs("evil-pkg", "1.0.0"),
		},
		{
			name: "download fetches",
			args: []string{"download", "evil-pkg==1.0.0"},
			want: pyPISpecs("evil-pkg", "1.0.0"),
		},
		{
			name: "wheel fetches",
			args: []string{"wheel", "evil-pkg==1.0.0"},
			want: pyPISpecs("evil-pkg", "1.0.0"),
		},
		{
			name:           "git URL is unresolved",
			args:           []string{"install", "git+https://example.invalid/repo@main"},
			wantUnres:      []string{"a dependency that is not a registry package"},
			wantIncomplete: true,
		},
		{
			name:           "archive URL is unresolved",
			args:           []string{"install", "https://example.invalid/evil-1.0-py3-none-any.whl"},
			wantUnres:      []string{"a dependency that is not a registry package"},
			wantIncomplete: true,
		},
		{
			name:           "missing local path is unresolved",
			args:           []string{"install", "./does-not-exist"},
			wantUnres:      []string{"a local path that does not exist"},
			wantIncomplete: true,
		},
		{
			name:           "unknown option is not guessed",
			args:           []string{"install", "--mystery", "requests==2.31.0"},
			wantUnres:      []string{"a pip install option the resolver does not recognize"},
			wantIncomplete: true,
		},
		{
			name:        "alternate index is a signal",
			args:        []string{"install", "--index-url", "https://example.invalid/simple", "requests==2.31.0"},
			want:        pyPISpecs("requests", "2.31.0"),
			wantSignals: 1,
		},
		{
			name: "bare install checks nothing",
			args: []string{"install"},
		},
		{
			name: "list proceeds",
			args: []string{"list"},
		},
		{
			name: "uninstall proceeds",
			args: []string{"uninstall", "requests"},
		},
		{
			name:           "unknown subcommand is incomplete",
			args:           []string{"frobnicate"},
			wantUnres:      []string{"pip frobnicate is not checked by the guard"},
			wantIncomplete: true,
		},
		{
			name: "version flag proceeds",
			args: []string{"--version"},
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			got := Resolve("pip", dir, tc.args)
			if !equalSpecs(got.Specs, tc.want) {
				t.Fatalf("specs = %+v, want %+v", got.Specs, tc.want)
			}
			if !equalStrings(got.Unresolved, tc.wantUnres) {
				t.Fatalf("unresolved = %v, want %v", got.Unresolved, tc.wantUnres)
			}
			if got.Incomplete != tc.wantIncomplete {
				t.Fatalf("incomplete = %v, want %v (%+v)", got.Incomplete, tc.wantIncomplete, got)
			}
			if len(got.Signals) != tc.wantSignals {
				t.Fatalf("signals = %+v, want %d", got.Signals, tc.wantSignals)
			}
		})
	}
}

// TestResolvePipRequirementsFile follows nested -r includes and proves a -c
// constraint file is read but never treated as an install.
func TestResolvePipRequirementsFile(t *testing.T) {
	const dir = "../../testdata/guard/pip/requirements"
	got := Resolve("pip", dir, []string{"install", "-r", "requirements.txt"})

	want := pyPISpecs(
		"deep-pkg", "8.8.8",
		"evil-pkg", "1.0.0",
		"extra-pkg", "3.2.1",
		"loose-pkg", "",
		"marked-pkg", "4.5.6",
		"nested-pkg", "7.7.7",
		"requests", "2.31.0",
	)
	if !equalSpecs(got.Specs, want) {
		t.Fatalf("specs = %+v, want %+v", got.Specs, want)
	}
	if got.Incomplete || len(got.Unresolved) != 0 {
		t.Fatalf("resolution = %+v, want complete", got)
	}
	for _, spec := range got.Specs {
		if spec.Name == "constrained-pkg" {
			t.Fatal("a -c constraint file was treated as an install")
		}
	}
	if len(got.Signals) != 1 || !strings.Contains(got.Signals[0].Message, "alternate package index") {
		t.Fatalf("signals = %+v, want one alternate-index warning", got.Signals)
	}
}

// TestResolvePipLocalProject reads a project's declared dependencies and
// reports the transitive set it cannot see.
func TestResolvePipLocalProject(t *testing.T) {
	const dir = "../../testdata/guard/pip"
	tests := []struct {
		name string
		args []string
		want []PkgSpec
	}{
		{
			name: "install the project",
			args: []string{"install", "./project"},
			want: pyPISpecs("evil-pkg", "1.0.0", "loose-pkg", "", "requests", "2.31.0"),
		},
		{
			name: "no-deps does not check the project's dependencies",
			args: []string{"install", "--no-deps", "./project"},
		},
		{
			name: "editable with extras",
			args: []string{"install", "-e", "./project[dev]"},
			want: pyPISpecs("evil-pkg", "1.0.0", "loose-pkg", "", "pytest", "7.4.0", "requests", "2.31.0"),
		},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			got := Resolve("pip", dir, tc.args)
			if !equalSpecs(got.Specs, tc.want) {
				t.Fatalf("specs = %+v, want %+v", got.Specs, tc.want)
			}
			if !got.Incomplete {
				t.Fatal("a local project's transitive set must be reported as incomplete")
			}
			if !containsSubstring(got.Unresolved, "build and transitive dependencies are not checked") {
				t.Fatalf("unresolved = %v, want the project's transitive reason", got.Unresolved)
			}
		})
	}
}

func TestResolveUV(t *testing.T) {
	const (
		lockDir      = "../../testdata/guard/uv/lock"
		gitDir       = "../../testdata/guard/uv/git"
		requirements = "../../testdata/guard/pip/requirements"
	)
	lockSpecs := pyPISpecs("certifi", "2024.2.2", "evil-dep", "6.6.6", "requests", "2.32.3")
	absLockDir, err := filepath.Abs(lockDir)
	if err != nil {
		t.Fatalf("abs: %v", err)
	}
	empty := t.TempDir()
	stub := t.TempDir()
	writeFile(t, stub, "uv.lock", "version = 1\n")
	plain := t.TempDir()
	script := t.TempDir()
	writeFile(t, script, "pep723.py", "# /// script\n"+
		"# requires-python = \">=3.11\"\n"+
		"# dependencies = [\n"+
		"#     \"evil-pkg==1.0.0\",\n"+
		"#     \"loose-pkg\",\n"+
		"# ]\n"+
		"# ///\n"+
		"print(\"hello\")\n")

	tests := []struct {
		name           string
		dir            string
		args           []string
		want           []PkgSpec
		wantCommand    string
		wantSource     string
		wantUnres      []string
		wantIncomplete bool
		wantSignals    int
	}{
		{
			name:        "sync reads the lockfile",
			dir:         lockDir,
			args:        []string{"sync"},
			want:        lockSpecs,
			wantCommand: "sync",
			wantSource:  "uv.lock",
		},
		{
			name:        "lock installs nothing and needs no lockfile",
			dir:         lockDir,
			args:        []string{"lock"},
			wantCommand: "lock",
		},
		{
			name:        "add checks named and locked packages",
			dir:         lockDir,
			args:        []string{"add", "pytest==8.0.0"},
			want:        pyPISpecs("certifi", "2024.2.2", "evil-dep", "6.6.6", "pytest", "8.0.0", "requests", "2.32.3"),
			wantCommand: "add",
			wantSource:  "arguments",
		},
		{
			name:        "add accepts uv's name@version",
			dir:         lockDir,
			args:        []string{"add", "pytest@8.0.0"},
			want:        pyPISpecs("certifi", "2024.2.2", "evil-dep", "6.6.6", "pytest", "8.0.0", "requests", "2.32.3"),
			wantCommand: "add",
			wantSource:  "arguments",
		},
		{
			name:        "add without packages reads the lockfile",
			dir:         lockDir,
			args:        []string{"add"},
			want:        lockSpecs,
			wantCommand: "add",
			wantSource:  "uv.lock",
		},
		{
			name:           "add without a lockfile is incomplete",
			dir:            empty,
			args:           []string{"add", "pkg==1.0.0"},
			want:           pyPISpecs("pkg", "1.0.0"),
			wantCommand:    "add",
			wantSource:     "arguments",
			wantUnres:      []string{"the uv.lock is missing or unreadable, so transitive dependencies are not checked"},
			wantIncomplete: true,
		},
		{
			name:           "sync without a lockfile is incomplete",
			dir:            empty,
			args:           []string{"sync"},
			wantCommand:    "sync",
			wantUnres:      []string{"the uv.lock is missing or unreadable, so transitive dependencies are not checked"},
			wantIncomplete: true,
		},
		{
			name:        "uv pip install is pip grammar",
			dir:         empty,
			args:        []string{"pip", "install", "requests==2.31.0"},
			want:        pyPISpecs("requests", "2.31.0"),
			wantCommand: "install",
			wantSource:  "arguments",
		},
		{
			name:        "uv pip sync reads its requirements files",
			dir:         requirements,
			args:        []string{"pip", "sync", "requirements.txt"},
			want:        pyPISpecs("deep-pkg", "8.8.8", "evil-pkg", "1.0.0", "extra-pkg", "3.2.1", "loose-pkg", "", "marked-pkg", "4.5.6", "nested-pkg", "7.7.7", "requests", "2.31.0"),
			wantCommand: "sync",
			wantSource:  "arguments",
			wantSignals: 1,
		},
		{
			name:           "sync takes no package arguments",
			dir:            lockDir,
			args:           []string{"sync", "pkg"},
			want:           lockSpecs,
			wantCommand:    "sync",
			wantSource:     "uv.lock",
			wantUnres:      []string{"uv sync takes no package arguments"},
			wantIncomplete: true,
		},
		{
			name:           "an empty lockfile is a stub",
			dir:            stub,
			args:           []string{"sync"},
			wantCommand:    "sync",
			wantUnres:      []string{"the uv.lock pins no packages, so transitive dependencies are not checked"},
			wantIncomplete: true,
		},
		{
			name:        "run syncs the project and reads the lockfile",
			dir:         lockDir,
			args:        []string{"run", "script.py"},
			want:        lockSpecs,
			wantCommand: "run",
			wantSource:  "uv.lock",
		},
		{
			name: "run --no-sync installs nothing from the project",
			dir:  lockDir,
			args: []string{"run", "--no-sync", "script.py"},
		},
		{
			name: "run --no-project ignores the project",
			dir:  lockDir,
			args: []string{"run", "--no-project", "script.py"},
		},
		{
			name: "run in a plain script directory proceeds",
			dir:  plain,
			args: []string{"run", "script.py"},
		},
		{
			name:        "run with a package checks it",
			dir:         lockDir,
			args:        []string{"run", "--with", "evil==1.0.0", "script.py"},
			want:        pyPISpecs("certifi", "2024.2.2", "evil", "1.0.0", "evil-dep", "6.6.6", "requests", "2.32.3"),
			wantCommand: "run",
			wantSource:  "arguments",
		},
		{
			name:        "run checks a PEP 723 script's dependencies",
			dir:         script,
			args:        []string{"run", "pep723.py"},
			want:        pyPISpecs("evil-pkg", "1.0.0", "loose-pkg", ""),
			wantCommand: "run",
			wantSource:  "arguments",
		},
		{
			name:        "run with requirements checks them",
			dir:         requirements,
			args:        []string{"run", "--with-requirements", "requirements.txt", "script.py"},
			want:        pyPISpecs("deep-pkg", "8.8.8", "evil-pkg", "1.0.0", "extra-pkg", "3.2.1", "loose-pkg", "", "marked-pkg", "4.5.6", "nested-pkg", "7.7.7", "requests", "2.31.0"),
			wantCommand: "run",
			wantSource:  "arguments",
			wantSignals: 1,
		},
		{
			name:        "tool install checks its package",
			dir:         empty,
			args:        []string{"tool", "install", "evil==1.0.0"},
			want:        pyPISpecs("evil", "1.0.0"),
			wantCommand: "tool install",
			wantSource:  "arguments",
		},
		{
			name:        "tool install accepts uv's name@version",
			dir:         empty,
			args:        []string{"tool", "install", "evil@1.0.0"},
			want:        pyPISpecs("evil", "1.0.0"),
			wantCommand: "tool install",
			wantSource:  "arguments",
		},
		{
			name:        "tool install --from names the package",
			dir:         empty,
			args:        []string{"tool", "install", "--from", "evil-pkg==1.0.0", "cli"},
			want:        pyPISpecs("evil-pkg", "1.0.0"),
			wantCommand: "tool install",
			wantSource:  "arguments",
		},
		{
			name:        "tool run is uvx",
			dir:         empty,
			args:        []string{"tool", "run", "evil==1.0.0"},
			want:        pyPISpecs("evil", "1.0.0"),
			wantCommand: "tool run",
			wantSource:  "arguments",
		},
		{
			name:        "tool upgrade checks its package",
			dir:         empty,
			args:        []string{"tool", "upgrade", "evil==1.0.0"},
			want:        pyPISpecs("evil", "1.0.0"),
			wantCommand: "tool upgrade",
			wantSource:  "arguments",
		},
		{
			name:           "tool upgrade without names is incomplete",
			dir:            empty,
			args:           []string{"tool", "upgrade"},
			wantCommand:    "tool upgrade",
			wantUnres:      []string{"uv tool upgrade without package names is not checked by the guard"},
			wantIncomplete: true,
		},
		{
			name: "venv installs no package",
			dir:  empty,
			args: []string{"venv"},
		},
		{
			name:        "venv --seed checks the build tools",
			dir:         empty,
			args:        []string{"venv", "--seed"},
			want:        pyPISpecs("pip", "", "setuptools", "", "wheel", ""),
			wantCommand: "venv",
			wantSource:  "arguments",
		},
		{
			name:        "venv --seed reports an alternate index",
			dir:         empty,
			args:        []string{"venv", "--seed", "--index-url", "https://example.invalid/simple"},
			want:        pyPISpecs("pip", "", "setuptools", "", "wheel", ""),
			wantCommand: "venv",
			wantSource:  "arguments",
			wantSignals: 1,
		},
		{
			name:           "venv --seed with an unknown option is incomplete",
			dir:            empty,
			args:           []string{"venv", "--seed", "--mystery"},
			want:           pyPISpecs("pip", "", "setuptools", "", "wheel", ""),
			wantCommand:    "venv",
			wantSource:     "arguments",
			wantUnres:      []string{"a uv venv option the resolver does not recognize"},
			wantIncomplete: true,
		},
		{
			name:           "build is not checked",
			dir:            empty,
			args:           []string{"build"},
			wantCommand:    "build",
			wantUnres:      []string{"uv build is not checked by the guard"},
			wantIncomplete: true,
		},
		{
			name: "version flag proceeds",
			dir:  empty,
			args: []string{"--version"},
		},
		{
			name:        "--directory moves the project",
			dir:         empty,
			args:        []string{"--directory", absLockDir, "sync"},
			want:        lockSpecs,
			wantCommand: "sync",
			wantSource:  "uv.lock",
		},
		{
			name:           "a git source in the lockfile is incomplete",
			dir:            gitDir,
			args:           []string{"sync"},
			wantCommand:    "sync",
			wantUnres:      []string{"a git dependency in uv.lock is not checked by the guard"},
			wantIncomplete: true,
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			got := Resolve("uv", tc.dir, tc.args)
			if !equalSpecs(got.Specs, tc.want) {
				t.Fatalf("specs = %+v, want %+v", got.Specs, tc.want)
			}
			if got.Command != tc.wantCommand {
				t.Fatalf("command = %q, want %q", got.Command, tc.wantCommand)
			}
			if got.Source != tc.wantSource {
				t.Fatalf("source = %q, want %q", got.Source, tc.wantSource)
			}
			if !equalStrings(got.Unresolved, tc.wantUnres) {
				t.Fatalf("unresolved = %v, want %v", got.Unresolved, tc.wantUnres)
			}
			if got.Incomplete != tc.wantIncomplete {
				t.Fatalf("incomplete = %v, want %v (%+v)", got.Incomplete, tc.wantIncomplete, got)
			}
			if len(got.Signals) != tc.wantSignals {
				t.Fatalf("signals = %+v, want %d", got.Signals, tc.wantSignals)
			}
		})
	}
}

func TestResolvePipxAndUVX(t *testing.T) {
	dir := t.TempDir()
	tests := []struct {
		name           string
		pm             string
		args           []string
		want           []PkgSpec
		wantCommand    string
		wantUnres      []string
		wantIncomplete bool
	}{
		{
			name:        "pipx install",
			pm:          "pipx",
			args:        []string{"install", "evil==1.0.0"},
			want:        pyPISpecs("evil", "1.0.0"),
			wantCommand: "install",
		},
		{
			name:        "pipx install --spec",
			pm:          "pipx",
			args:        []string{"install", "--spec", "evil==1.0.0"},
			want:        pyPISpecs("evil", "1.0.0"),
			wantCommand: "install",
		},
		{
			name:        "pipx inject skips the venv",
			pm:          "pipx",
			args:        []string{"inject", "my-venv", "evil==1.0.0"},
			want:        pyPISpecs("evil", "1.0.0"),
			wantCommand: "inject",
		},
		{
			name:        "pipx upgrade names a package",
			pm:          "pipx",
			args:        []string{"upgrade", "evil"},
			want:        pyPISpecs("evil", ""),
			wantCommand: "upgrade",
		},
		{
			name:           "pipx upgrade without names is incomplete",
			pm:             "pipx",
			args:           []string{"upgrade"},
			wantCommand:    "upgrade",
			wantUnres:      []string{"pipx upgrade without package names reads the installed inventory, which the guard does not keep"},
			wantIncomplete: true,
		},
		{
			name: "pipx list proceeds",
			pm:   "pipx",
			args: []string{"list"},
		},
		{
			name:           "pipx install-all reads the local inventory",
			pm:             "pipx",
			args:           []string{"install-all"},
			wantCommand:    "install-all",
			wantUnres:      []string{"pipx install-all reads the installed inventory, which the guard does not keep"},
			wantIncomplete: true,
		},
		{
			name:        "pipx global flag before run",
			pm:          "pipx",
			args:        []string{"--verbose", "run", "evil==1.0.0"},
			want:        pyPISpecs("evil", "1.0.0"),
			wantCommand: "pipx",
		},
		{
			name:        "pipx run resolves one package",
			pm:          "pipx",
			args:        []string{"run", "--spec", "evil==1.0.0", "cli"},
			want:        pyPISpecs("evil", "1.0.0"),
			wantCommand: "pipx",
		},
		{
			name:        "uvx pinned",
			pm:          "uvx",
			args:        []string{"evil==1.0.0"},
			want:        pyPISpecs("evil", "1.0.0"),
			wantCommand: "uvx",
		},
		{
			name:        "uvx at version",
			pm:          "uvx",
			args:        []string{"evil@1.0.0"},
			want:        pyPISpecs("evil", "1.0.0"),
			wantCommand: "uvx",
		},
		{
			name:        "uvx --from names the package",
			pm:          "uvx",
			args:        []string{"--from", "evil==1.0.0", "cli"},
			want:        pyPISpecs("evil", "1.0.0"),
			wantCommand: "uvx",
		},
		{
			name:        "uvx --with adds a checked package",
			pm:          "uvx",
			args:        []string{"--with", "extra==2.0.0", "evil==1.0.0"},
			want:        pyPISpecs("evil", "1.0.0", "extra", "2.0.0"),
			wantCommand: "uvx",
		},
		{
			name:           "uvx git URL is incomplete",
			pm:             "uvx",
			args:           []string{"git+https://example.invalid/repo"},
			wantCommand:    "uvx",
			wantIncomplete: true,
		},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			got := Resolve(tc.pm, dir, tc.args)
			if !equalSpecs(got.Specs, tc.want) {
				t.Fatalf("specs = %+v, want %+v", got.Specs, tc.want)
			}
			if got.Command != tc.wantCommand {
				t.Fatalf("command = %q, want %q", got.Command, tc.wantCommand)
			}
			if len(tc.wantUnres) > 0 && !equalStrings(got.Unresolved, tc.wantUnres) {
				t.Fatalf("unresolved = %v, want %v", got.Unresolved, tc.wantUnres)
			}
			if got.Incomplete != tc.wantIncomplete {
				t.Fatalf("incomplete = %v, want %v (%+v)", got.Incomplete, tc.wantIncomplete, got)
			}
		})
	}
}

// TestRunPythonManagers drives one real Run per Python tool against the fake
// execer: a match blocks without execing, and a clean invocation execs the
// manager with its original arguments.
func TestRunPythonManagers(t *testing.T) {
	now := time.Date(2026, 12, 7, 12, 0, 0, 0, time.UTC)

	blocked := []struct {
		pm   string
		dir  string
		args []string
		key  string
	}{
		{"pip", t.TempDir(), []string{"install", "evil-pkg==1.0.0"}, "PyPI|evil-pkg|1.0.0"},
		{"uv", "../../testdata/guard/uv/lock", []string{"sync"}, "PyPI|evil-dep|6.6.6"},
		{"uv", "../../testdata/guard/uv/lock", []string{"run", "script.py"}, "PyPI|evil-dep|6.6.6"},
		{"pipx", t.TempDir(), []string{"install", "evil-pkg==1.0.0"}, "PyPI|evil-pkg|1.0.0"},
		{"uvx", t.TempDir(), []string{"evil-pkg@1.0.0"}, "PyPI|evil-pkg|1.0.0"},
	}
	for _, tc := range blocked {
		t.Run(tc.pm+" blocks", func(t *testing.T) {
			matcher := &fakeMatcher{
				hits:    map[string][]malwaredb.Match{tc.key: {{ID: "MAL-2026-0001"}}},
				checked: true,
			}
			execer := &fakeExecer{}
			var out bytes.Buffer
			result, err := Run(context.Background(),
				Deps{Matcher: matcher, Index: recentIndex(now), Execer: execer},
				Request{PM: tc.pm, Args: tc.args, Dir: tc.dir, Options: Options{Now: now}},
				&out, FormatTable)
			if !errors.Is(err, ErrBlocked) {
				t.Fatalf("Run error = %v, want ErrBlocked", err)
			}
			if !result.Verdict.Blocked {
				t.Fatal("Verdict.Blocked = false, want true")
			}
			if len(execer.calls) != 0 {
				t.Fatalf("execer calls = %+v, want none for a blocked install", execer.calls)
			}
		})
	}

	clean := []struct {
		pm   string
		dir  string
		args []string
	}{
		{"pip", t.TempDir(), []string{"install", "clean-pkg==1.0.0"}},
		{"uv", "../../testdata/guard/uv/lock", []string{"sync"}},
		{"pipx", t.TempDir(), []string{"install", "clean-pkg==1.0.0"}},
		{"uvx", t.TempDir(), []string{"clean-pkg@1.0.0"}},
	}
	for _, tc := range clean {
		t.Run(tc.pm+" execs", func(t *testing.T) {
			matcher := &fakeMatcher{checked: true, hits: map[string][]malwaredb.Match{}}
			execer := &fakeExecer{}
			var out bytes.Buffer
			if _, err := Run(context.Background(),
				Deps{Matcher: matcher, Index: recentIndex(now), Execer: execer},
				Request{PM: tc.pm, Args: tc.args, Dir: tc.dir, Options: Options{Now: now}},
				&out, FormatTable); err != nil {
				t.Fatalf("Run: %v", err)
			}
			if len(execer.calls) != 1 {
				t.Fatalf("execer calls = %+v, want one", execer.calls)
			}
			if execer.calls[0].name != tc.pm {
				t.Fatalf("exec name = %q, want %q", execer.calls[0].name, tc.pm)
			}
			if !equalStrings(execer.calls[0].args, tc.args) {
				t.Fatalf("exec args = %v, want %v", execer.calls[0].args, tc.args)
			}
		})
	}
}

// TestRunPythonUnpinnedAndIncomplete covers the two fail-policy edges the
// Python managers share: an unpinned request blocks on any advisory, and an
// incomplete resolution proceeds interactively but blocks under --strict.
func TestRunPythonUnpinnedAndIncomplete(t *testing.T) {
	now := time.Date(2026, 12, 7, 12, 0, 0, 0, time.UTC)

	t.Run("unpinned request blocks", func(t *testing.T) {
		matcher := &fakeMatcher{
			hits:    map[string][]malwaredb.Match{"PyPI|evil-pkg|": {{ID: "MAL-2026-0001", Unpinned: true, AffectedVersions: []string{"1.0.0"}}}},
			checked: true,
		}
		execer := &fakeExecer{}
		var out bytes.Buffer
		_, err := Run(context.Background(),
			Deps{Matcher: matcher, Index: recentIndex(now), Execer: execer},
			Request{PM: "pip", Args: []string{"install", "evil-pkg"}, Dir: t.TempDir(), Options: Options{Now: now}},
			&out, FormatTable)
		if !errors.Is(err, ErrBlocked) {
			t.Fatalf("Run error = %v, want ErrBlocked", err)
		}
		if len(execer.calls) != 0 {
			t.Fatalf("execer calls = %+v, want none", execer.calls)
		}
		if !strings.Contains(out.String(), "pin a version to check it") {
			t.Fatalf("verdict is missing the unpinned coverage:\n%s", out.String())
		}
	})

	t.Run("incomplete proceeds interactively", func(t *testing.T) {
		execer := &fakeExecer{}
		var out bytes.Buffer
		result, err := Run(context.Background(),
			Deps{Matcher: &fakeMatcher{checked: true}, Index: recentIndex(now), Execer: execer},
			Request{PM: "pip", Args: []string{"install", "./missing"}, Dir: t.TempDir(), Options: Options{Now: now}},
			&out, FormatTable)
		if err != nil {
			t.Fatalf("Run: %v", err)
		}
		if !result.Verdict.Proceed || result.Verdict.Blocked {
			t.Fatalf("verdict = %+v, want proceed", result.Verdict)
		}
		if len(execer.calls) != 1 {
			t.Fatalf("execer calls = %+v, want one", execer.calls)
		}
	})

	t.Run("incomplete blocks under strict", func(t *testing.T) {
		execer := &fakeExecer{}
		var out bytes.Buffer
		_, err := Run(context.Background(),
			Deps{Matcher: &fakeMatcher{checked: true}, Index: recentIndex(now), Execer: execer},
			Request{PM: "pip", Args: []string{"install", "./missing"}, Dir: t.TempDir(), Options: Options{Now: now, Strict: true}},
			&out, FormatTable)
		if !errors.Is(err, ErrBlocked) {
			t.Fatalf("Run error = %v, want ErrBlocked", err)
		}
		if len(execer.calls) != 0 {
			t.Fatalf("execer calls = %+v, want none", execer.calls)
		}
	})
}

// TestRunPythonAlternateIndexSignal proves a pip --index-url is reported as a
// warning while the packages it installs are still checked.
func TestRunPythonAlternateIndexSignal(t *testing.T) {
	now := time.Date(2026, 12, 7, 12, 0, 0, 0, time.UTC)
	var out bytes.Buffer
	result, err := Run(context.Background(),
		Deps{Matcher: &fakeMatcher{checked: true}, Index: recentIndex(now), Execer: &fakeExecer{}},
		Request{
			PM:      "pip",
			Args:    []string{"install", "--index-url", "https://example.invalid/simple", "clean-pkg==1.0.0"},
			Dir:     t.TempDir(),
			Options: Options{Now: now, Check: true},
		}, &out, FormatTable)
	if err != nil {
		t.Fatalf("Run: %v", err)
	}
	if len(result.Verdict.Signals) != 1 {
		t.Fatalf("signals = %+v, want one", result.Verdict.Signals)
	}
	if !strings.Contains(out.String(), "alternate package index") {
		t.Fatalf("verdict is missing the index signal:\n%s", out.String())
	}
	if len(result.Specs) != 1 || result.Specs[0].Name != "clean-pkg" {
		t.Fatalf("specs = %+v, want clean-pkg", result.Specs)
	}
}

// TestRunPythonStrictCleanInvocations proves --strict does not block an
// invocation whose resolution is complete: a requirements file with only exact
// pins, and a read-only uv pip subcommand.
func TestRunPythonStrictCleanInvocations(t *testing.T) {
	now := time.Date(2026, 12, 7, 12, 0, 0, 0, time.UTC)
	dir := t.TempDir()
	writeFile(t, dir, "requirements.txt", "requests==2.31.0\nurllib3==2.2.1\n")

	tests := []struct {
		name string
		pm   string
		args []string
	}{
		{"pip requirements with exact pins", "pip", []string{"install", "-r", "requirements.txt"}},
		{"uv pip list", "uv", []string{"pip", "list"}},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			execer := &fakeExecer{}
			var out bytes.Buffer
			result, err := Run(context.Background(),
				Deps{Matcher: &fakeMatcher{checked: true, hits: map[string][]malwaredb.Match{}}, Index: recentIndex(now), Execer: execer},
				Request{PM: tc.pm, Args: tc.args, Dir: dir, Options: Options{Now: now, Strict: true}},
				&out, FormatTable)
			if err != nil {
				t.Fatalf("Run: %v (verdict %+v)", err, result.Verdict)
			}
			if result.Verdict.Blocked {
				t.Fatalf("verdict = %+v, want a pass", result.Verdict)
			}
			if len(execer.calls) != 1 {
				t.Fatalf("execer calls = %+v, want one", execer.calls)
			}
		})
	}
}

// TestRunUVStrictEdges covers the uv invocations that install nothing or
// install from a project, under the fail-closed policy.
func TestRunUVStrictEdges(t *testing.T) {
	now := time.Date(2026, 12, 7, 12, 0, 0, 0, time.UTC)
	const lockDir = "../../testdata/guard/uv/lock"
	clean := func() *fakeMatcher {
		return &fakeMatcher{checked: true, hits: map[string][]malwaredb.Match{}}
	}

	t.Run("run --no-sync proceeds", func(t *testing.T) {
		execer := &fakeExecer{}
		var out bytes.Buffer
		if _, err := Run(context.Background(),
			Deps{Matcher: clean(), Index: recentIndex(now), Execer: execer},
			Request{PM: "uv", Args: []string{"run", "--no-sync", "script.py"}, Dir: lockDir, Options: Options{Now: now, Strict: true}},
			&out, FormatTable); err != nil {
			t.Fatalf("Run: %v", err)
		}
		if len(execer.calls) != 1 {
			t.Fatalf("execer calls = %+v, want one", execer.calls)
		}
	})

	t.Run("run in a plain directory proceeds", func(t *testing.T) {
		execer := &fakeExecer{}
		var out bytes.Buffer
		if _, err := Run(context.Background(),
			Deps{Matcher: clean(), Index: recentIndex(now), Execer: execer},
			Request{PM: "uv", Args: []string{"run", "script.py"}, Dir: t.TempDir(), Options: Options{Now: now, Strict: true}},
			&out, FormatTable); err != nil {
			t.Fatalf("Run: %v", err)
		}
		if len(execer.calls) != 1 {
			t.Fatalf("execer calls = %+v, want one", execer.calls)
		}
	})

	t.Run("lock needs no lockfile", func(t *testing.T) {
		execer := &fakeExecer{}
		var out bytes.Buffer
		result, err := Run(context.Background(),
			Deps{Matcher: clean(), Index: recentIndex(now), Execer: execer},
			Request{PM: "uv", Args: []string{"lock"}, Dir: t.TempDir(), Options: Options{Now: now, Strict: true}},
			&out, FormatTable)
		if err != nil {
			t.Fatalf("Run: %v", err)
		}
		if result.Verdict.Blocked || !result.Verdict.Proceed {
			t.Fatalf("verdict = %+v, want proceed", result.Verdict)
		}
		if len(execer.calls) != 1 {
			t.Fatalf("execer calls = %+v, want one", execer.calls)
		}
	})

	t.Run("venv --seed checks the build tools", func(t *testing.T) {
		execer := &fakeExecer{}
		var out bytes.Buffer
		result, err := Run(context.Background(),
			Deps{Matcher: clean(), Index: recentIndex(now), Execer: execer},
			Request{PM: "uv", Args: []string{"venv", "--seed"}, Dir: t.TempDir(), Options: Options{Now: now, Strict: true}},
			&out, FormatTable)
		if err != nil {
			t.Fatalf("Run: %v", err)
		}
		if len(result.Specs) != 3 {
			t.Fatalf("specs = %+v, want pip, setuptools and wheel", result.Specs)
		}
		for _, spec := range result.Specs {
			if spec.Ecosystem != EcosystemPyPI || spec.Version != "" {
				t.Fatalf("spec = %+v, want an unpinned PyPI package", spec)
			}
		}
	})
}

// TestResolvePipDirectReferenceInRequirements proves a `name @ url` line keeps
// its own reason instead of being read as a malformed package name.
func TestResolvePipDirectReferenceInRequirements(t *testing.T) {
	dir := t.TempDir()
	writeFile(t, dir, "requirements.txt", "direct-pkg @ https://example.invalid/direct-pkg-1.0-py3-none-any.whl\n")

	got := Resolve("pip", dir, []string{"install", "-r", "requirements.txt"})
	if len(got.Specs) != 0 {
		t.Fatalf("specs = %+v, want none", got.Specs)
	}
	if !got.Incomplete {
		t.Fatal("a direct reference must make the resolution incomplete")
	}
	if !containsSubstring(got.Unresolved, "a direct reference that is not a registry package") {
		t.Fatalf("unresolved = %v, want the direct-reference reason", got.Unresolved)
	}
}

// TestResolvePipDirectReferenceArgument covers the same form on the command
// line, where a .tar.gz suffix used to route it to the local-path branch.
func TestResolvePipDirectReferenceArgument(t *testing.T) {
	got := Resolve("pip", t.TempDir(), []string{"install", "evil-pkg @ https://example.invalid/x.tar.gz"})
	if len(got.Specs) != 0 || !got.Incomplete {
		t.Fatalf("resolution = %+v, want incomplete with no specs", got)
	}
	if !containsSubstring(got.Unresolved, "a direct reference that is not a registry package") {
		t.Fatalf("unresolved = %v, want the direct-reference reason", got.Unresolved)
	}
	if containsSubstring(got.Unresolved, "local path") {
		t.Fatalf("unresolved = %v, must not name a local path", got.Unresolved)
	}
}

// containsSubstring reports whether any entry contains want.
func containsSubstring(list []string, want string) bool {
	for _, item := range list {
		if strings.Contains(item, want) {
			return true
		}
	}
	return false
}
