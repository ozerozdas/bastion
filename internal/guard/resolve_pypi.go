package guard

import (
	"os"
	"path/filepath"
	"sort"
	"strings"

	"github.com/BurntSushi/toml"
)

// This file resolves the Python package managers: pip, uv, pipx and uvx. They
// install from PyPI, so every package they name is matched as EcosystemPyPI.
// pip is deliberately reached only through the `pip` executable: `python -m
// pip` bypasses the shim and is documented as out of scope.
//
// The option tables are deliberately conservative, like the node managers'. An
// option absent from all of them makes the resolution incomplete instead of
// letting its value be read as a package name.

const (
	// maxRequirementsBytes bounds one requirements file read. A requirements
	// file is configuration; a larger one is not parsed at all.
	maxRequirementsBytes = 256 << 10
	// maxRequirementsFiles bounds how many files one invocation may pull in
	// through -r/-c, including nested includes.
	maxRequirementsFiles = 16
	// maxUVLockfileBytes bounds the uv.lock read. A monorepo lock can be large,
	// so an oversized file degrades to "no pins", never a partial parse.
	maxUVLockfileBytes = maxLockfileBytes
)

// pipInstallCommands are the pip subcommands that fetch packages: install
// installs them, download and wheel fetch them to save or build.
var pipInstallCommands = map[string]struct{}{
	"install":  {},
	"download": {},
	"wheel":    {},
}

// pipNonInstallCommands are the pip subcommands known to install nothing. Any
// other subcommand is reported as incomplete, because an unknown one may
// install packages the guard never sees.
var pipNonInstallCommands = map[string]struct{}{
	"list":       {},
	"freeze":     {},
	"show":       {},
	"uninstall":  {},
	"check":      {},
	"config":     {},
	"cache":      {},
	"debug":      {},
	"help":       {},
	"search":     {},
	"index":      {},
	"hash":       {},
	"inspect":    {},
	"completion": {},
	// uv pip's read-only subcommands, reached through the same label.
	"compile": {},
	"tree":    {},
}

// pipRequirementFileFlags and pipConstraintFileFlags name files to read. A
// requirements file installs; a constraints file only narrows what another
// requirement resolves to, so its entries are never installs.
var (
	pipRequirementFileFlags = map[string]struct{}{"-r": {}, "--requirement": {}, "--requirements": {}}
	pipConstraintFileFlags  = map[string]struct{}{"-c": {}, "--constraint": {}, "--constraints": {}}
	pipEditableFlags        = map[string]struct{}{"-e": {}, "--editable": {}}
)

// pipIndexFlags point pip (or uv) at a package index other than the default.
// They are not a resolution failure: the requested packages are still checkable,
// but the alternative source is worth a warning.
var pipIndexFlags = map[string]struct{}{
	"-i": {}, "--index-url": {}, "--extra-index-url": {},
	"-f": {}, "--find-links": {}, "--index": {}, "--default-index": {},
}

// pipValueFlags take the next argument as their value, so that argument is not
// a package name. The table is the union of pip's install options and uv's
// pip-compatible ones, because uv deliberately accepts pip's grammar.
var pipValueFlags = map[string]struct{}{
	"--target": {}, "-t": {}, "--prefix": {}, "--root": {}, "--src": {},
	"--dest": {}, "-d": {}, "--wheel-dir": {}, "-w": {},
	"--upgrade-strategy": {}, "--platform": {}, "--python-version": {},
	"--implementation": {}, "--abi": {}, "--progress-bar": {},
	"--root-user-action": {}, "--report": {}, "--cache-dir": {},
	"--cert": {}, "--client-cert": {}, "--proxy": {}, "--retries": {},
	"--timeout": {}, "--exists-action": {}, "--log": {},
	"--global-option": {}, "--install-option": {}, "--config-settings": {},
	"-C": {}, "--config-setting": {}, "--use-feature": {},
	"--use-deprecated": {}, "--only-binary": {}, "--no-binary": {},
	"--hash": {}, "--trusted-host": {}, "--user-agent": {},
	// The alternate-index options also take a value, so the prefix reader
	// before a subcommand skips it too.
	"-i": {}, "--index-url": {}, "--extra-index-url": {},
	"-f": {}, "--find-links": {}, "--index": {}, "--default-index": {},
	// uv's own options, accepted by uv pip install and uv add.
	"--python": {}, "-p": {}, "--index-strategy": {}, "--keyring-provider": {},
	"--link-mode": {}, "--resolution": {}, "--prerelease": {},
	"--exclude-newer": {}, "--directory": {}, "--project": {},
	"--config-file": {}, "--color": {}, "--python-preference": {},
	"--upgrade-package": {}, "-P": {}, "--no-install-package": {},
	"--group": {}, "--extra": {}, "--only-group": {}, "--no-group": {},
	"--package": {}, "--build-constraint": {}, "--no-build-package": {},
	"--allow-insecure-host": {}, "--env-file": {}, "--bounds": {},
	"--optional": {}, "--default-groups": {}, "--no-default-groups": {},
	"--module": {}, "-m": {},
}

// pipBoolFlags take no value, so the next argument may be a package name.
var pipBoolFlags = map[string]struct{}{
	"-U": {}, "--upgrade": {}, "--user": {}, "--pre": {}, "--no-deps": {},
	"--no-cache-dir": {}, "--no-color": {}, "--quiet": {}, "-q": {},
	"--verbose": {}, "-v": {}, "--isolated": {}, "--no-build-isolation": {},
	"--use-pep517": {}, "--no-use-pep517": {}, "--ignore-installed": {},
	"-I": {}, "--force-reinstall": {}, "--no-compile": {}, "--compile": {},
	"--no-warn-script-location": {}, "--no-warn-conflicts": {},
	"--break-system-packages": {}, "--require-hashes": {}, "--no-verify": {},
	"--prefer-binary": {}, "--no-index": {}, "--disable-pip-version-check": {},
	"--no-input": {}, "--no-clean": {}, "--check-build-dependencies": {},
	"--no-build": {}, "--no-config": {}, "--offline": {}, "--no-progress": {},
	"--refresh": {}, "--exact": {}, "--inexact": {}, "--no-sources": {},
	"--all-groups": {}, "--dev": {}, "--no-dev": {}, "--system": {},
	"--no-system": {}, "--native-tls": {}, "--no-native-tls": {},
	"--managed-python": {}, "--no-managed-python": {},
	"--no-python-downloads": {}, "--reinstall": {}, "--no-editable": {},
	"--all-extras": {}, "--frozen": {}, "--no-frozen": {}, "--locked": {},
	"--no-locked": {}, "--no-project": {}, "--no-sync": {}, "--script": {},
	"--gui-script": {}, "--no-env-file": {}, "--no-install-project": {},
	"--all": {}, "--all-packages": {}, "--no-emit-project": {},
	"--dry-run": {}, "--ignore-requires-python": {}, "-D": {},
	"--help": {}, "-h": {}, "--version": {}, "-V": {},
}

// pipPackageValueFlags name packages as their value rather than configuration.
// `uv tool install --from pkg` installs pkg, and `uv tool run --with pkg`
// installs pkg into the tool's environment.
var pipPackageValueFlags = map[string]struct{}{
	"--from": {}, "--with": {},
}

// pythonState accumulates one Python resolution: the exact package specs, the
// reasons they could not all be resolved, and the advisory index signals.
type pythonState struct {
	specs      []PkgSpec
	seen       map[string]struct{}
	unresolved []string
	reasons    map[string]struct{}
	signals    []ReviewSignal
	signalSeen map[string]struct{}
	visited    map[string]struct{}
	files      int
	// workDir is the invocation's working directory. pip resolves a local
	// requirement directory relative to it (not to the requirements file that
	// named it), so it is the base for a project read from a file.
	workDir string
	// atVersion accepts uv's `name@version` form, which pip's PEP 508 parser
	// does not. It is set only for the uv commands that document it.
	atVersion bool
	// noDeps is set when --no-deps keeps a local project's declared
	// dependencies from installing, so they are not checked as requested.
	noDeps bool
}

func newPythonState(workDir string) *pythonState {
	return &pythonState{
		seen:       make(map[string]struct{}),
		reasons:    make(map[string]struct{}),
		signalSeen: make(map[string]struct{}),
		visited:    make(map[string]struct{}),
		workDir:    workDir,
	}
}

// addSpec records one exact package, ignoring a duplicate.
func (st *pythonState) addSpec(spec PkgSpec) {
	key := spec.Name + "\x00" + spec.Version
	if _, duplicate := st.seen[key]; duplicate {
		return
	}
	st.seen[key] = struct{}{}
	st.specs = append(st.specs, spec)
}

// addReason records why one requested package could not be checked, once. Raw
// arguments are never echoed: they may carry credentials.
func (st *pythonState) addReason(reason string) {
	if _, duplicate := st.reasons[reason]; duplicate {
		return
	}
	st.reasons[reason] = struct{}{}
	st.unresolved = append(st.unresolved, reason)
}

// addIndexSignal reports an alternate package index once.
func (st *pythonState) addIndexSignal() {
	const message = "an alternate package index is configured"
	if _, duplicate := st.signalSeen[message]; duplicate {
		return
	}
	st.signalSeen[message] = struct{}{}
	st.signals = append(st.signals, ReviewSignal{Level: levelWarn, Message: message})
}

// resolution renders the accumulated state. The source is "arguments" when the
// invocation named packages; the callers that read a lockfile override it.
func (st *pythonState) resolution(command, source string) Resolution {
	specs := append([]PkgSpec(nil), st.specs...)
	sortSpecs(specs)
	if len(specs) == 0 {
		source = ""
	}
	signals := append([]ReviewSignal(nil), st.signals...)
	sort.Slice(signals, func(i, j int) bool { return signals[i].Message < signals[j].Message })
	return Resolution{
		Command:    command,
		Specs:      specs,
		Source:     source,
		Unresolved: append([]string(nil), st.unresolved...),
		Signals:    signals,
		Incomplete: len(st.unresolved) > 0,
	}
}

// ResolvePip turns a pip command line into the packages it would install.
// Packages named as arguments win, -r/--requirement files are read (recursively,
// within a budget), and a local project argument contributes its declared
// dependencies. -c/--constraint files are read but never install anything.
func ResolvePip(dir string, args []string) Resolution {
	return resolvePipCommand("pip", dir, args, newPythonState(dir), false)
}

// resolvePipCommand finds pip's subcommand, skipping the options that precede
// it, and resolves the install family. label names the command in a message,
// so `uv pip` and `pip` report what the user typed. syncFiles marks the uv
// flavour, where `sync`'s positionals are requirements files.
func resolvePipCommand(label, dir string, args []string, st *pythonState, syncFiles bool) Resolution {
	i, ok := skipKnownFlags(args, pipValueFlags, pipBoolFlags)
	if !ok {
		return Resolution{
			Unresolved: []string{"a " + label + " option before the command is not recognized"},
			Incomplete: true,
		}
	}
	if i >= len(args) {
		// No subcommand: pip prints its help.
		return Resolution{}
	}
	command := args[i]
	rest := args[i+1:]
	if syncFiles && command == "sync" {
		st.walkInstallArguments(label+" sync", dir, rest, true)
		return st.resolution(command, "arguments")
	}
	if _, installs := pipInstallCommands[command]; installs {
		st.walkInstallArguments(label+" "+command, dir, rest, false)
		return st.resolution(command, "arguments")
	}
	if _, known := pipNonInstallCommands[command]; known {
		return Resolution{}
	}
	return Resolution{
		Command:    command,
		Unresolved: []string{label + " " + command + " is not checked by the guard"},
		Incomplete: true,
	}
}

// walkInstallArguments reads a pip-style install command line: positional
// requirements, requirement and constraint files, editable requirements, and
// the index options. When positionalFiles is true the positionals are
// requirements files (uv pip sync installs from the files it names), not
// package names. An option the table does not cover stops the walk, because its
// value could otherwise be read as a package name.
func (st *pythonState) walkInstallArguments(label, dir string, args []string, positionalFiles bool) {
	for i := 0; i < len(args); i++ {
		arg := args[i]
		if arg == "--" {
			for _, rest := range args[i+1:] {
				if positionalFiles {
					st.loadRequirements(rest, dir, true)
				} else {
					st.addInstallArgument(rest, dir)
				}
			}
			return
		}
		if !strings.HasPrefix(arg, "-") || arg == "-" {
			if positionalFiles {
				st.loadRequirements(arg, dir, true)
			} else {
				st.addInstallArgument(arg, dir)
			}
			continue
		}

		name, value, inline := strings.Cut(arg, "=")
		takeValue := func() (string, bool) {
			if inline {
				return value, true
			}
			if i+1 >= len(args) {
				return "", false
			}
			i++
			return args[i], true
		}

		switch {
		case isOneOf(name, pipRequirementFileFlags):
			path, ok := takeValue()
			if !ok {
				st.addReason("a " + label + " requirement option without a file")
				return
			}
			st.loadRequirements(path, dir, true)
		case isOneOf(name, pipConstraintFileFlags):
			path, ok := takeValue()
			if !ok {
				st.addReason("a " + label + " constraint option without a file")
				return
			}
			st.loadRequirements(path, dir, false)
		case isOneOf(name, pipEditableFlags):
			path, ok := takeValue()
			if !ok {
				st.addReason("a " + label + " editable option without a path")
				return
			}
			st.addEditable(path, dir)
		case isOneOf(name, pipIndexFlags):
			st.addIndexSignal()
			if !inline && i+1 < len(args) {
				i++
			}
		case isOneOf(name, pipPackageValueFlags):
			pkg, ok := takeValue()
			if !ok {
				st.addReason("a " + label + " option that needs a package")
				return
			}
			st.addInstallArgument(pkg, dir)
		case isOneOf(name, pipValueFlags):
			if !inline {
				i++
			}
		case name == "--no-deps":
			st.noDeps = true
		case isOneOf(name, pipBoolFlags):
			// Boolean: the next argument may be a package name.
		default:
			st.addReason("a " + label + " option the resolver does not recognize")
			return
		}
	}
}

// skipKnownFlags returns the index of the first argument that is not one of the
// known options, consuming each option's value. An unknown option is not
// skipped: the caller reports it as incomplete rather than guessing.
func skipKnownFlags(args []string, valueFlags, boolFlags map[string]struct{}) (int, bool) {
	i := 0
	for i < len(args) {
		arg := args[i]
		if arg == "--" {
			return i + 1, true
		}
		if !strings.HasPrefix(arg, "-") || arg == "-" {
			return i, true
		}
		name, _, inline := strings.Cut(arg, "=")
		if _, takesValue := valueFlags[name]; takesValue {
			if !inline {
				i++
			}
			i++
			continue
		}
		if _, boolean := boolFlags[name]; boolean {
			i++
			continue
		}
		return 0, false
	}
	return i, true
}

// addInstallArgument maps one install argument onto packages. A local path
// contributes the dependencies its pyproject.toml declares; anything else is
// parsed as a requirement.
func (st *pythonState) addInstallArgument(raw, dir string) {
	raw = strings.TrimSpace(raw)
	if raw == "" {
		return
	}
	// A PEP 508 direct reference (`name @ url`) can end in .tar.gz or .whl;
	// catch it before the local-path test so the reason names it correctly.
	if hasDirectReference(strings.Fields(raw)) {
		st.addReason("a direct reference that is not a registry package")
		return
	}
	if isLocalPythonPath(raw) {
		st.addLocalProject(raw, dir)
		return
	}
	st.addRequirement(raw)
}

// addEditable maps the value of -e/--editable. Editable installs are local
// projects or VCS checkouts; a bare name is not an editable install at all.
func (st *pythonState) addEditable(raw, dir string) {
	raw = strings.TrimSpace(raw)
	if isLocalPythonPath(raw) {
		st.addLocalProject(raw, dir)
		return
	}
	if pythonNonRegistrySpec(raw) != "" {
		st.addReason("an editable dependency that is not a local project")
		return
	}
	st.addReason("an editable requirement that is not a local path")
}

// addRequirement parses one PEP 508 requirement and records it, or records why
// it is not a PyPI package the guard can check.
func (st *pythonState) addRequirement(raw string) {
	spec, reason := pythonRequirementSpec(raw)
	if reason != "" && st.atVersion {
		if alternative, alternativeReason := atVersionPythonSpec(raw); alternativeReason == "" {
			spec, reason = alternative, ""
		}
	}
	if reason != "" {
		st.addReason(reason)
		return
	}
	st.addSpec(spec)
}

// atVersionPythonSpec reads uv's `name@version` form. splitPythonSpec already
// knows it, and the name is validated before it is used.
func atVersionPythonSpec(raw string) (PkgSpec, string) {
	raw = strings.TrimSpace(raw)
	name, version := splitPythonSpec(raw)
	if name == raw {
		return PkgSpec{}, "not a name@version requirement"
	}
	normalized, reason := normalizePythonName(name)
	if reason != "" {
		return PkgSpec{}, reason
	}
	return PkgSpec{Ecosystem: EcosystemPyPI, Name: normalized, Version: exactPythonVersion(version)}, ""
}

// pythonRequirementSpec maps one requirement onto an exact PyPI package. A
// version pinned with == or === is kept; a range, an extra or a marker leaves
// the name with no version, so only advisories covering every version can
// match. The guard never pretends a range is a pin.
func pythonRequirementSpec(raw string) (PkgSpec, string) {
	spec := strings.TrimSpace(raw)
	if spec == "" {
		return PkgSpec{}, "an empty requirement"
	}
	// PEP 508 direct reference: `name @ url` installs from the URL, not from
	// the index.
	if strings.Contains(spec, " @ ") {
		return PkgSpec{}, "a direct reference that is not a registry package"
	}
	if reason := pythonNonRegistrySpec(spec); reason != "" {
		return PkgSpec{}, reason
	}
	name, version := splitPythonRequirement(spec)
	normalized, reason := normalizePythonName(name)
	if reason != "" {
		return PkgSpec{}, reason
	}
	return PkgSpec{Ecosystem: EcosystemPyPI, Name: normalized, Version: version}, ""
}

// splitPythonRequirement extracts the name and, when the requirement pins one
// exactly, the version. Extras are dropped, a marker is ignored, and every
// other comparator leaves the version empty.
func splitPythonRequirement(spec string) (name, version string) {
	spec = strings.TrimSpace(spec)
	if i := strings.IndexByte(spec, ';'); i >= 0 {
		// An environment marker is ignored: the package is installed when the
		// marker holds, and over-reporting is safer than missing it.
		spec = strings.TrimSpace(spec[:i])
	}
	if i := strings.IndexByte(spec, '['); i >= 0 {
		if end := strings.IndexByte(spec[i:], ']'); end >= 0 {
			spec = spec[:i] + spec[i+end+1:]
		} else {
			spec = spec[:i]
		}
	}
	if i := strings.Index(spec, "==="); i > 0 {
		return spec[:i], exactPythonVersion(spec[i+3:])
	}
	if i := strings.Index(spec, "=="); i > 0 {
		return spec[:i], exactPythonVersion(spec[i+2:])
	}
	if i := strings.IndexAny(spec, "<>=!~"); i > 0 {
		return spec[:i], ""
	}
	return spec, ""
}

// exactPythonVersion returns the version when the requirement pins exactly one,
// and empty otherwise. A wildcard, a comma-separated set or a comparator means
// the request is not a pin.
func exactPythonVersion(version string) string {
	version = strings.TrimSpace(version)
	version = strings.TrimPrefix(version, "v")
	if version == "" {
		return ""
	}
	if strings.ContainsAny(version, "*<>=!~, ;\\/") {
		return ""
	}
	if first := version[0]; first < '0' || first > '9' {
		return ""
	}
	return version
}

// pythonNonRegistrySpec reports why a requirement does not name a PyPI package:
// a VCS or URL reference, a local path, or a wheel/sdist/archive file.
func pythonNonRegistrySpec(spec string) string {
	lower := strings.ToLower(spec)
	for _, prefix := range []string{
		"git+", "hg+", "svn+", "bzr+", "git:", "file:",
		"http:", "https:", "ftp:",
	} {
		if strings.HasPrefix(lower, prefix) {
			return "a dependency that is not a registry package"
		}
	}
	if strings.HasPrefix(spec, ".") || strings.HasPrefix(spec, "/") ||
		strings.HasPrefix(spec, "~") || strings.HasPrefix(spec, "\\") ||
		strings.Contains(spec, "\\") {
		return "a path that is not a PyPI package"
	}
	for _, suffix := range []string{
		".whl", ".zip", ".tar.gz", ".tar.bz2", ".tar.xz", ".tgz", ".tar",
	} {
		if strings.HasSuffix(lower, suffix) {
			return "a package file that is not a PyPI package"
		}
	}
	return ""
}

// isLocalPythonPath reports whether an install argument names a local path
// rather than a requirement. A VCS or URL reference is not a local path even
// though it may end in an archive suffix.
func isLocalPythonPath(raw string) bool {
	base, _ := splitPythonExtras(raw)
	base = strings.TrimSpace(base)
	lower := strings.ToLower(base)
	for _, prefix := range []string{"git+", "hg+", "svn+", "bzr+", "http:", "https:", "ftp:"} {
		if strings.HasPrefix(lower, prefix) {
			return false
		}
	}
	if strings.HasPrefix(lower, "file:") {
		return true
	}
	if strings.HasPrefix(base, ".") || strings.HasPrefix(base, "/") ||
		strings.HasPrefix(base, "~") || strings.HasPrefix(base, "\\") ||
		strings.Contains(base, "\\") {
		return true
	}
	for _, suffix := range []string{
		".whl", ".zip", ".tar.gz", ".tar.bz2", ".tar.xz", ".tgz", ".tar",
	} {
		if strings.HasSuffix(lower, suffix) {
			return true
		}
	}
	return false
}

// splitPythonExtras separates a trailing extras group from a path:
// "./project[dev]" becomes "./project" and ["dev"].
func splitPythonExtras(raw string) (string, []string) {
	open := strings.IndexByte(raw, '[')
	end := strings.LastIndexByte(raw, ']')
	if open < 0 || end < open {
		return raw, nil
	}
	base := raw[:open] + raw[end+1:]
	var extras []string
	for _, extra := range strings.Split(raw[open+1:end], ",") {
		if extra = strings.TrimSpace(extra); extra != "" {
			extras = append(extras, extra)
		}
	}
	return base, extras
}

// normalizePythonName validates and PEP 503-normalizes a package name. The
// index normalizes the same way, so a requirement written `Evil_Pkg` matches an
// advisory for `evil-pkg`.
func normalizePythonName(name string) (string, string) {
	name = strings.TrimSpace(name)
	if name == "" {
		return "", "an empty package name"
	}
	for i := 0; i < len(name); i++ {
		c := name[i]
		valid := c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z' ||
			c >= '0' && c <= '9' || c == '-' || c == '_' || c == '.'
		if !valid {
			return "", "a name that is not a PyPI package"
		}
	}
	if !isPyPIAlnum(name[0]) || !isPyPIAlnum(name[len(name)-1]) {
		return "", "a name that is not a PyPI package"
	}
	return normalizePythonNamePEP503(name), ""
}

// normalizePythonNamePEP503 applies PEP 503: lower-case, with runs of "-", "_"
// and "." replaced by a single "-".
func normalizePythonNamePEP503(name string) string {
	var out strings.Builder
	pendingSeparator := false
	for _, r := range strings.ToLower(name) {
		if r == '-' || r == '_' || r == '.' {
			pendingSeparator = true
			continue
		}
		if pendingSeparator && out.Len() > 0 {
			out.WriteByte('-')
		}
		pendingSeparator = false
		out.WriteRune(r)
	}
	return out.String()
}

func isPyPIAlnum(c byte) bool {
	return c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z' || c >= '0' && c <= '9'
}

// resolvePythonExecutor checks the one package uvx or `pipx run` would fetch,
// through the same resolveCommand the MCP inventory uses, so both agree. The
// extra packages a uvx --with adds to the environment are checked too.
func resolvePythonExecutor(pm string, args []string) Resolution {
	spec, reason := resolveCommand(pm, args)
	if reason != "" {
		return Resolution{Command: pm, Unresolved: []string{reason}, Incomplete: true}
	}
	name, nameReason := normalizePythonName(spec.Name)
	if spec.Ecosystem != EcosystemPyPI || nameReason != "" {
		return Resolution{
			Command:    pm,
			Unresolved: []string{"a package that is not on PyPI: " + pm},
			Incomplete: true,
		}
	}
	st := newPythonState("")
	st.atVersion = true
	st.addSpec(PkgSpec{Ecosystem: EcosystemPyPI, Name: name, Version: exactPythonVersion(spec.Version)})
	for _, extra := range executorWithValues(args) {
		st.addRequirement(extra)
	}
	return st.resolution(pm, "arguments")
}

// executorWithValues returns the values of any --with options before the
// executor's positional command. --with adds a package to the environment the
// executor builds, so it is installed like the named package.
func executorWithValues(args []string) []string {
	var out []string
	for i := 0; i < len(args); i++ {
		arg := args[i]
		if arg == "--" || !strings.HasPrefix(arg, "-") || arg == "-" {
			break
		}
		name, value, inline := strings.Cut(arg, "=")
		if name == "--with" {
			if inline {
				out = append(out, value)
				continue
			}
			if i+1 < len(args) {
				i++
				out = append(out, args[i])
			}
			continue
		}
		if _, takesValue := pythonExecutorFlags.value[name]; takesValue {
			if !inline {
				i++
			}
			continue
		}
		if _, boolean := pythonExecutorFlags.boolean[name]; boolean {
			continue
		}
		break
	}
	return out
}

// loadRequirements reads one requirements or constraints file. A requirements
// file contributes its entries as installs; a constraints file is read only so
// its includes and options are seen, never as an install. Nested includes are
// followed within a file and byte budget, keyed by cleaned path so a cycle
// terminates.
func (st *pythonState) loadRequirements(path, baseDir string, install bool) {
	if st.files >= maxRequirementsFiles {
		st.addReason("the requirements files are too many or too large to check")
		return
	}
	path = strings.TrimSpace(path)
	if path == "" {
		st.addReason("a requirements file without a path")
		return
	}
	if !filepath.IsAbs(path) {
		path = filepath.Join(baseDir, path)
	}
	path = filepath.Clean(path)
	if _, seen := st.visited[path]; seen {
		return
	}
	st.visited[path] = struct{}{}

	data, ok := readCapped(path, maxRequirementsBytes)
	if !ok {
		st.addReason("a requirements file that could not be read")
		return
	}
	st.files++
	for _, line := range joinRequirementLines(string(data)) {
		st.parseRequirementLine(line, filepath.Dir(path), install)
	}
}

// joinRequirementLines joins pip's backslash continuations, so one logical
// requirement is parsed as one line.
func joinRequirementLines(content string) []string {
	lines := make([]string, 0, 16)
	var current strings.Builder
	for _, raw := range strings.Split(content, "\n") {
		line := strings.TrimSuffix(raw, "\r")
		trimmed := strings.TrimRight(line, " \t")
		if strings.HasSuffix(trimmed, "\\") {
			current.WriteString(strings.TrimSuffix(trimmed, "\\"))
			current.WriteByte(' ')
			continue
		}
		current.WriteString(line)
		lines = append(lines, current.String())
		current.Reset()
	}
	if current.Len() > 0 {
		lines = append(lines, current.String())
	}
	return lines
}

// parseRequirementLine reads one logical line of a requirements file. Comment
// stripping follows pip: a "#" at the start of the line or after whitespace
// begins a comment.
func (st *pythonState) parseRequirementLine(line, baseDir string, install bool) {
	line = stripRequirementComment(line)
	line = strings.TrimSpace(line)
	if line == "" {
		return
	}
	if strings.HasPrefix(line, "-") {
		st.parseRequirementOption(line, baseDir, install)
		return
	}
	if !install {
		return
	}
	// Drop pip options appended to the requirement (--hash=…, --config-settings
	// …, …). They are values, not packages.
	if i := strings.Index(line, " --"); i >= 0 {
		line = line[:i]
	}
	// A marker is ignored, but whitespace around a comparator is removed so
	// `name == 1.0` is read as the pin it is.
	if i := strings.IndexByte(line, ';'); i >= 0 {
		line = line[:i]
	}
	// PEP 508 direct reference: `name @ url` installs from the URL, not from
	// the index. The spaces around the @ are what identify it, so this is
	// checked before the whitespace is collapsed.
	if hasDirectReference(strings.Fields(line)) {
		st.addReason("a direct reference that is not a registry package")
		return
	}
	line = strings.Join(strings.Fields(line), "")
	if line == "" {
		return
	}
	// A requirement directory resolves against the working directory, as pip
	// does, while a nested -r/-c path resolved against the file above.
	st.addInstallArgument(line, st.workDir)
}

// hasDirectReference reports whether requirement line fields name a PEP 508
// direct reference (`name @ url`), where the @ is its own field.
func hasDirectReference(fields []string) bool {
	for i := 1; i+1 < len(fields); i++ {
		if fields[i] == "@" {
			return true
		}
	}
	return false
}

// stripRequirementComment cuts a pip comment from a line.
func stripRequirementComment(line string) string {
	for i := 0; i < len(line); i++ {
		if line[i] != '#' {
			continue
		}
		if i == 0 || line[i-1] == ' ' || line[i-1] == '\t' {
			return line[:i]
		}
	}
	return line
}

// parseRequirementOption reads a pip option line inside a requirements file.
// An unknown option is reported as incomplete: its value could be a package.
func (st *pythonState) parseRequirementOption(line, baseDir string, install bool) {
	fields := strings.Fields(line)
	name, value, inline := strings.Cut(fields[0], "=")
	nextValue := func() (string, bool) {
		if inline {
			return value, true
		}
		if len(fields) < 2 {
			return "", false
		}
		return fields[1], true
	}

	switch {
	case isOneOf(name, pipRequirementFileFlags):
		path, ok := nextValue()
		if !ok {
			st.addReason("a requirements file include without a path")
			return
		}
		st.loadRequirements(path, baseDir, install)
	case isOneOf(name, pipConstraintFileFlags):
		path, ok := nextValue()
		if !ok {
			st.addReason("a requirements constraint without a path")
			return
		}
		st.loadRequirements(path, baseDir, false)
	case isOneOf(name, pipEditableFlags):
		if !install {
			return
		}
		path, ok := nextValue()
		if !ok {
			st.addReason("an editable requirement without a path")
			return
		}
		st.addEditable(path, st.workDir)
	case isOneOf(name, pipIndexFlags):
		st.addIndexSignal()
	case isOneOf(name, pipValueFlags):
		// A configuration value inside the file, not a package.
	case isOneOf(name, pipBoolFlags):
		// A flag, not a package.
	default:
		st.addReason("an option in a requirements file is not recognized")
	}
}

// addLocalProject reads the dependencies a local project declares. pip has no
// project lockfile it understands here, so the build and transitive
// dependencies stay invisible and the resolution is incomplete.
func (st *pythonState) addLocalProject(raw, baseDir string) {
	base, extras := splitPythonExtras(raw)
	base = strings.TrimSpace(base)
	base = strings.TrimPrefix(base, "file:")
	if base == "" {
		st.addReason("an empty local path")
		return
	}
	if !filepath.IsAbs(base) {
		base = filepath.Join(baseDir, base)
	}
	base = filepath.Clean(base)

	info, err := os.Stat(base)
	if err != nil {
		st.addReason("a local path that does not exist")
		return
	}
	if !info.IsDir() {
		st.addReason("a local package file that is not checked by the guard")
		return
	}
	st.readPyProject(base, extras)
}

// pyProjectManifest is the part of pyproject.toml the guard reads.
type pyProjectManifest struct {
	Project struct {
		Dependencies         []string            `toml:"dependencies"`
		Dynamic              []string            `toml:"dynamic"`
		OptionalDependencies map[string][]string `toml:"optional-dependencies"`
	} `toml:"project"`
}

// readPyProject adds the dependencies a local project declares and records why
// the rest of its install cannot be checked.
func (st *pythonState) readPyProject(dir string, extras []string) {
	data, ok := readCapped(filepath.Join(dir, "pyproject.toml"), maxManifestBytes)
	if !ok {
		st.addReason("a local project without a readable pyproject.toml")
		return
	}
	var manifest pyProjectManifest
	meta, err := toml.Decode(string(data), &manifest)
	if err != nil {
		st.addReason("a local project whose pyproject.toml could not be read")
		return
	}
	if !meta.IsDefined("project") {
		st.addReason("a local project without a [project] table")
		return
	}
	if !st.noDeps {
		for _, dynamic := range manifest.Project.Dynamic {
			if dynamic == "dependencies" {
				st.addReason("a local project with dynamic dependencies")
				break
			}
		}
		for _, dep := range manifest.Project.Dependencies {
			st.addRequirement(dep)
		}
		for _, extra := range extras {
			deps, ok := manifest.Project.OptionalDependencies[extra]
			if !ok {
				st.addReason("an optional dependency group that is not declared")
				continue
			}
			for _, dep := range deps {
				st.addRequirement(dep)
			}
		}
	}
	st.addReason("a local project's build and transitive dependencies are not checked")
}

// ResolveUV turns a uv command line into the packages it would install.
func ResolveUV(dir string, args []string) Resolution {
	dir = pythonProjectDir(dir, args)
	i, ok := skipKnownFlags(args, pipValueFlags, pipBoolFlags)
	if !ok {
		return Resolution{
			Unresolved: []string{"a uv option before the command is not recognized"},
			Incomplete: true,
		}
	}
	if i >= len(args) {
		// A bare uv prints its help.
		return Resolution{}
	}
	command := args[i]
	rest := args[i+1:]

	switch command {
	case "pip":
		return resolvePipCommand("uv pip", dir, rest, newPythonState(dir), true)
	case "add":
		return resolveUVAdd(dir, rest)
	case "sync":
		return resolveUVProject(dir, command, rest)
	case "lock":
		// uv lock only writes the lockfile; it installs nothing, so it does
		// not need an existing uv.lock to read.
		return resolveUVLockCommand(dir, rest)
	case "run":
		return resolveUVRun(dir, rest)
	case "venv":
		return resolveUVVenv(dir, rest)
	case "tool":
		return resolveUVTool(dir, rest)
	case "remove", "init", "python", "cache", "self",
		"help", "version", "export", "tree", "generate-shell-completion",
		"publish":
		// These install no Python package from the index. `uv build` and
		// anything not listed here is reported as incomplete instead.
		return Resolution{}
	default:
		return Resolution{
			Command:    command,
			Unresolved: []string{"uv " + command + " is not checked by the guard"},
			Incomplete: true,
		}
	}
}

// resolveUVAdd checks the packages named on the command line plus the full
// transitive set uv.lock pins, because uv add also syncs the project.
func resolveUVAdd(dir string, args []string) Resolution {
	st := newPythonState(dir)
	st.atVersion = true
	st.walkInstallArguments("uv add", dir, args, false)
	named := len(st.specs) > 0
	st.readUVLock(dir)
	source := "arguments"
	if !named {
		source = "uv.lock"
	}
	return st.resolution("add", source)
}

// resolveUVProject reads uv.lock for a project-wide install (uv sync).
func resolveUVProject(dir, command string, args []string) Resolution {
	st := newPythonState(dir)
	st.walkFlagsOnly("uv "+command, args)
	st.readUVLock(dir)
	return st.resolution(command, "uv.lock")
}

// resolveUVLockCommand reads `uv lock`. It resolves the project into a
// lockfile but installs nothing, so no existing uv.lock is required: the
// command has nothing to check.
func resolveUVLockCommand(dir string, args []string) Resolution {
	st := newPythonState(dir)
	st.walkFlagsOnly("uv lock", args)
	return st.resolution("lock", "uv.lock")
}

// resolveUVVenv reads `uv venv`. An unseeded venv installs nothing; --seed
// installs pip, setuptools and wheel from the index, so those are checked
// unpinned, and an alternate index is reported as a warning.
func resolveUVVenv(dir string, args []string) Resolution {
	seeded := false
	indexConfigured := false
	unknownOption := ""
	for i := 0; i < len(args); i++ {
		arg := args[i]
		if arg == "--" {
			break
		}
		if !strings.HasPrefix(arg, "-") || arg == "-" {
			// The optional venv path.
			continue
		}
		name, _, inline := strings.Cut(arg, "=")
		switch {
		case name == "--seed":
			seeded = true
		case isOneOf(name, pipIndexFlags):
			indexConfigured = true
			if !inline {
				i++
			}
		case isOneOf(name, pipValueFlags):
			if !inline {
				i++
			}
		case isOneOf(name, pipBoolFlags):
			// Boolean: no value follows.
		default:
			unknownOption = "a uv venv option the resolver does not recognize"
		}
		if unknownOption != "" {
			break
		}
	}
	if !seeded {
		// Without --seed the venv is created empty.
		return Resolution{}
	}
	st := newPythonState(dir)
	for _, name := range []string{"pip", "setuptools", "wheel"} {
		st.addSpec(PkgSpec{Ecosystem: EcosystemPyPI, Name: name})
	}
	if indexConfigured {
		st.addIndexSignal()
	}
	if unknownOption != "" {
		st.addReason(unknownOption)
	}
	return st.resolution("venv", "arguments")
}

// walkFlagsOnly reads a command that takes options but no package arguments.
// A positional argument is incomplete: this resolver cannot tell what it would
// install.
func (st *pythonState) walkFlagsOnly(label string, args []string) {
	for i := 0; i < len(args); i++ {
		arg := args[i]
		if arg == "--" {
			if i+1 < len(args) {
				st.addReason(label + " takes no package arguments")
			}
			return
		}
		if !strings.HasPrefix(arg, "-") || arg == "-" {
			st.addReason(label + " takes no package arguments")
			return
		}
		name, _, inline := strings.Cut(arg, "=")
		switch {
		case isOneOf(name, pipIndexFlags):
			st.addIndexSignal()
			if !inline {
				i++
			}
		case isOneOf(name, pipValueFlags):
			if !inline {
				i++
			}
		case isOneOf(name, pipBoolFlags):
			// Boolean: no value follows.
		default:
			st.addReason("a " + label + " option the resolver does not recognize")
			return
		}
	}
}

// resolveUVRun checks the packages `uv run` would install. uv locks and syncs
// the project it finds before it runs, so a pyproject.toml in the directory or
// an ancestor contributes the full set uv.lock pins, unless --no-sync or
// --no-project keeps that environment out of the run. The packages --with adds
// and the dependencies a PEP 723 script declares are checked too.
func resolveUVRun(dir string, args []string) Resolution {
	st := newPythonState(dir)
	st.atVersion = true
	collected := false
	projectInstall := true
	script := ""
	for i := 0; i < len(args); i++ {
		arg := args[i]
		if arg == "--" {
			// Everything after -- is the command to run.
			if i+1 < len(args) {
				script = args[i+1]
			}
			break
		}
		if !strings.HasPrefix(arg, "-") || arg == "-" {
			// The script or command: the rest belongs to it.
			script = arg
			break
		}
		name, value, inline := strings.Cut(arg, "=")
		takeValue := func() (string, bool) {
			if inline {
				return value, true
			}
			if i+1 >= len(args) {
				return "", false
			}
			i++
			return args[i], true
		}
		switch {
		case name == "--with":
			pkg, ok := takeValue()
			if !ok {
				st.addReason("a uv run --with option without a package")
				return st.resolution("run", "arguments")
			}
			collected = true
			st.addInstallArgument(pkg, dir)
		case name == "--with-requirements":
			path, ok := takeValue()
			if !ok {
				st.addReason("a uv run --with-requirements option without a file")
				return st.resolution("run", "arguments")
			}
			collected = true
			st.loadRequirements(path, dir, true)
		case name == "--with-editable":
			path, ok := takeValue()
			if !ok {
				st.addReason("a uv run --with-editable option without a path")
				return st.resolution("run", "arguments")
			}
			collected = true
			st.addLocalProject(path, dir)
		case name == "--no-sync", name == "--no-project":
			// Neither syncs the project, so its lockfile installs nothing.
			projectInstall = false
		case isOneOf(name, pipIndexFlags):
			st.addIndexSignal()
			if !inline {
				i++
			}
		case isOneOf(name, pipValueFlags):
			if !inline {
				i++
			}
		case isOneOf(name, pipBoolFlags):
			// Boolean: no value follows.
		default:
			st.addReason("a uv run option the resolver does not recognize")
			return st.resolution("run", "arguments")
		}
	}
	if st.readPEP723Script(script, dir) {
		collected = true
	}
	if projectInstall {
		if root, ok := findPythonProject(dir); ok {
			st.readUVLock(root)
		}
	}
	if !collected && len(st.unresolved) == 0 && len(st.specs) == 0 {
		return Resolution{}
	}
	source := "uv.lock"
	if collected {
		source = "arguments"
	}
	return st.resolution("run", source)
}

// findPythonProject returns the nearest directory at or above dir that holds a
// pyproject.toml. uv discovers the project the same way when it syncs before a
// run.
func findPythonProject(dir string) (string, bool) {
	if dir == "" {
		return "", false
	}
	dir = filepath.Clean(dir)
	for {
		info, err := os.Stat(filepath.Join(dir, "pyproject.toml"))
		if err == nil && info.Mode().IsRegular() {
			return dir, true
		}
		parent := filepath.Dir(dir)
		if parent == dir {
			return "", false
		}
		dir = parent
	}
}

// readPEP723Script adds the dependencies a PEP 723 inline script metadata block
// declares, and reports whether the script has such a block. A script with no
// block, or one that is not a readable .py file, contributes nothing.
func (st *pythonState) readPEP723Script(script, baseDir string) bool {
	if script == "" || !strings.EqualFold(filepath.Ext(script), ".py") {
		return false
	}
	path := script
	if !filepath.IsAbs(path) {
		path = filepath.Join(baseDir, path)
	}
	info, err := os.Stat(path)
	if err != nil || !info.Mode().IsRegular() {
		return false
	}
	data, ok := readCapped(path, maxRequirementsBytes)
	if !ok {
		st.addReason("a script whose PEP 723 metadata could not be read")
		return true
	}
	body, found := pep723Metadata(string(data))
	if !found {
		return false
	}
	var meta struct {
		Dependencies []string `toml:"dependencies"`
	}
	if _, err := toml.Decode(body, &meta); err != nil {
		st.addReason("a script whose PEP 723 metadata could not be parsed")
		return true
	}
	for _, dep := range meta.Dependencies {
		st.addRequirement(dep)
	}
	return true
}

// pep723Metadata returns the TOML body of a PEP 723 `# /// script` block with
// the leading comment marker removed from each line.
func pep723Metadata(content string) (string, bool) {
	lines := strings.Split(content, "\n")
	for i, line := range lines {
		if strings.TrimSpace(strings.TrimSuffix(line, "\r")) != "# /// script" {
			continue
		}
		var body strings.Builder
		for _, inner := range lines[i+1:] {
			inner = strings.TrimSpace(strings.TrimSuffix(inner, "\r"))
			if inner == "# ///" {
				return body.String(), true
			}
			if !strings.HasPrefix(inner, "#") {
				// A line that is not a comment ends the block early: the
				// metadata is malformed, not something to guess at.
				return "", false
			}
			body.WriteString(strings.TrimSpace(strings.TrimPrefix(inner, "#")))
			body.WriteByte('\n')
		}
		return "", false
	}
	return "", false
}

// resolveUVTool resolves `uv tool`'s subcommands: install and upgrade check the
// packages they name, run is uvx, and the rest either install nothing or are
// reported as incomplete.
func resolveUVTool(dir string, args []string) Resolution {
	i, ok := skipKnownFlags(args, pipValueFlags, pipBoolFlags)
	if !ok {
		return Resolution{
			Unresolved: []string{"a uv tool option before the command is not recognized"},
			Incomplete: true,
		}
	}
	if i >= len(args) {
		return Resolution{}
	}
	sub := args[i]
	rest := args[i+1:]

	switch sub {
	case "install":
		return resolveUVToolInstall(dir, rest)
	case "upgrade":
		st := newPythonState(dir)
		st.walkInstallArguments("uv tool upgrade", dir, rest, false)
		if len(st.specs) == 0 && len(st.unresolved) == 0 {
			st.addReason("uv tool upgrade without package names is not checked by the guard")
		}
		return st.resolution("tool upgrade", "arguments")
	case "run":
		res := resolvePythonExecutor("uvx", rest)
		res.Command = "tool run"
		return res
	case "list", "dir", "uninstall", "update-shell", "ensurepath",
		"help", "version", "completion":
		return Resolution{}
	default:
		return Resolution{
			Command:    "tool " + sub,
			Unresolved: []string{"uv tool " + sub + " is not checked by the guard"},
			Incomplete: true,
		}
	}
}

// resolveUVToolInstall reads `uv tool install`. When an explicit --from names
// the package, the positional argument is the executable name, so it is not a
// package to check; otherwise the positional is the package.
func resolveUVToolInstall(dir string, args []string) Resolution {
	st := newPythonState(dir)
	st.atVersion = true
	var from []string
	var positional []string
	for i := 0; i < len(args); i++ {
		arg := args[i]
		if arg == "--" {
			positional = append(positional, args[i+1:]...)
			break
		}
		if !strings.HasPrefix(arg, "-") || arg == "-" {
			positional = append(positional, arg)
			continue
		}
		name, value, inline := strings.Cut(arg, "=")
		takeValue := func() (string, bool) {
			if inline {
				return value, true
			}
			if i+1 >= len(args) {
				return "", false
			}
			i++
			return args[i], true
		}
		switch {
		case name == "--from":
			pkg, ok := takeValue()
			if !ok {
				st.addReason("a uv tool install --from option without a package")
				return st.resolution("tool install", "arguments")
			}
			from = append(from, pkg)
		case name == "--with":
			pkg, ok := takeValue()
			if !ok {
				st.addReason("a uv tool install --with option without a package")
				return st.resolution("tool install", "arguments")
			}
			st.addInstallArgument(pkg, dir)
		case isOneOf(name, pipRequirementFileFlags):
			path, ok := takeValue()
			if !ok {
				st.addReason("a uv tool install requirement option without a file")
				return st.resolution("tool install", "arguments")
			}
			st.loadRequirements(path, dir, true)
		case name == "--with-requirements":
			path, ok := takeValue()
			if !ok {
				st.addReason("a uv tool install --with-requirements option without a file")
				return st.resolution("tool install", "arguments")
			}
			st.loadRequirements(path, dir, true)
		case name == "--with-editable":
			path, ok := takeValue()
			if !ok {
				st.addReason("a uv tool install --with-editable option without a path")
				return st.resolution("tool install", "arguments")
			}
			st.addLocalProject(path, dir)
		case isOneOf(name, pipIndexFlags):
			st.addIndexSignal()
			if !inline {
				i++
			}
		case isOneOf(name, pipValueFlags):
			if !inline {
				i++
			}
		case isOneOf(name, pipBoolFlags):
			// Boolean: no value follows.
		default:
			st.addReason("a uv tool install option the resolver does not recognize")
			return st.resolution("tool install", "arguments")
		}
	}
	if len(from) > 0 {
		for _, pkg := range from {
			st.addInstallArgument(pkg, dir)
		}
	} else {
		for _, pkg := range positional {
			st.addInstallArgument(pkg, dir)
		}
	}
	return st.resolution("tool install", "arguments")
}

// pythonProjectDir returns the project directory a uv invocation reads:
// --directory/--project move it, relative to dir unless absolute.
func pythonProjectDir(dir string, args []string) string {
	dirFlags := map[string]struct{}{"--directory": {}, "--project": {}}
	return projectDir(dir, args, dirFlags, pipValueFlags)
}

// uvLockfile is the part of uv.lock the guard reads: every resolved package
// with its exact version and its source.
type uvLockfile struct {
	Package []uvLockPackage `toml:"package"`
}

type uvLockPackage struct {
	Name    string         `toml:"name"`
	Version string         `toml:"version"`
	Source  map[string]any `toml:"source"`
}

// readUVLock adds the exact versions uv.lock pins. It reports a missing or
// unreadable lockfile, or one that pins nothing, as incomplete: without it the
// transitive set is invisible.
func (st *pythonState) readUVLock(dir string) {
	pins, unresolved, packages, ok := readUVLockPins(dir)
	if !ok {
		st.addReason("the uv.lock is missing or unreadable, so transitive dependencies are not checked")
		return
	}
	for _, reason := range unresolved {
		st.addReason(reason)
	}
	for name, versions := range pins {
		for _, version := range versions {
			st.addSpec(PkgSpec{Ecosystem: EcosystemPyPI, Name: name, Version: version})
		}
	}
	// A lockfile with no package entry at all is a stub. One that lists only
	// the local project (and perhaps local workspace members) is a real, empty
	// install: nothing comes from PyPI, so there is nothing to call unchecked.
	if packages == 0 {
		st.addReason("the uv.lock pins no packages, so transitive dependencies are not checked")
	}
}

// readUVLockPins reads <dir>/uv.lock and returns the registry packages it pins,
// keyed by PEP 503-normalized name, the non-registry sources it cannot check,
// and how many package entries the file lists. Local workspace members and the
// project itself are skipped: they are local code, and their registry
// dependencies appear in the lock separately.
func readUVLockPins(dir string) (map[string][]string, []string, int, bool) {
	if dir == "" {
		return nil, nil, 0, false
	}
	data, ok := readCapped(filepath.Join(dir, "uv.lock"), maxUVLockfileBytes)
	if !ok {
		return nil, nil, 0, false
	}
	return parseUVLock(data)
}

// parseUVLock reads a uv.lock. The bool reports whether the file was
// understood; a TOML error degrades to "no pins" rather than a partial read.
// The int is how many named package entries the file lists, local ones
// included, so an empty project is not mistaken for a stub lockfile.
func parseUVLock(data []byte) (map[string][]string, []string, int, bool) {
	var lock uvLockfile
	if err := toml.Unmarshal(data, &lock); err != nil {
		return nil, nil, 0, false
	}
	pins := make(map[string][]string, len(lock.Package))
	unresolved := make([]string, 0, 1)
	seenReason := make(map[string]struct{}, 1)
	packages := 0
	for _, pkg := range lock.Package {
		if pkg.Name == "" {
			continue
		}
		packages++
		if reason := uvLocalSourceReason(pkg); reason != "" {
			if _, duplicate := seenReason[reason]; !duplicate {
				seenReason[reason] = struct{}{}
				unresolved = append(unresolved, reason)
			}
			continue
		}
		if _, local := pkg.Source["editable"]; local {
			continue
		}
		if _, local := pkg.Source["virtual"]; local {
			continue
		}
		if _, local := pkg.Source["directory"]; local {
			continue
		}
		if _, local := pkg.Source["path"]; local {
			continue
		}
		if name, reason := normalizePythonName(pkg.Name); reason == "" {
			pins[name] = appendUniqueVersion(pins[name], exactPythonVersion(pkg.Version))
		}
	}
	return pins, unresolved, packages, true
}

// uvLocalSourceReason names a uv.lock source the guard cannot check: a git or
// URL dependency. An editable, virtual, directory or path source is local code
// and is skipped by the caller.
func uvLocalSourceReason(pkg uvLockPackage) string {
	if _, ok := pkg.Source["git"]; ok {
		return `a git dependency in uv.lock is not checked by the guard`
	}
	if _, ok := pkg.Source["url"]; ok {
		return `a URL dependency in uv.lock is not checked by the guard`
	}
	return ""
}

// ResolvePipx turns a pipx command line into the packages it would install or
// run. `pipx run` goes through the shared executor resolver, so it agrees with
// the MCP inventory; install/upgrade/inject use the pip requirement grammar.
func ResolvePipx(dir string, args []string) Resolution {
	prefixValue := map[string]struct{}{}
	prefixBool := map[string]struct{}{
		"--version": {}, "-V": {}, "--help": {}, "-h": {},
		"--quiet": {}, "-q": {}, "--verbose": {}, "-v": {},
	}
	i, ok := skipKnownFlags(args, prefixValue, prefixBool)
	if !ok {
		return Resolution{
			Unresolved: []string{"a pipx option before the command is not recognized"},
			Incomplete: true,
		}
	}
	if i >= len(args) {
		return Resolution{}
	}
	command := args[i]
	rest := args[i+1:]

	switch command {
	case "run":
		// The shared resolver expects the command to come first, after any
		// pipx global flags this function already skipped.
		return resolvePythonExecutor("pipx", append([]string{command}, rest...))
	case "install", "upgrade", "inject", "reinstall":
		return resolvePipxInstall(command, dir, rest)
	case "install-all", "upgrade-all", "reinstall-all":
		return Resolution{
			Command:    command,
			Unresolved: []string{"pipx " + command + " reads the installed inventory, which the guard does not keep"},
			Incomplete: true,
		}
	case "list", "uninstall", "uninstall-all", "environment", "ensurepath",
		"completions", "help", "version":
		return Resolution{}
	case "runpip":
		return Resolution{
			Command:    command,
			Unresolved: []string{"pipx runpip runs an arbitrary pip command, which is not checked by the guard"},
			Incomplete: true,
		}
	default:
		return Resolution{
			Command:    command,
			Unresolved: []string{"pipx " + command + " is not checked by the guard"},
			Incomplete: true,
		}
	}
}

// pipxValueFlags are pipx's own options that take a value.
var pipxValueFlags = map[string]struct{}{
	"--python": {}, "--pip-args": {}, "--suffix": {}, "--backend": {},
	"--preinstall": {}, "--index-url": {}, "-i": {}, "--spec": {},
	"--inject": {},
}

// pipxBoolFlags are pipx's own flags.
var pipxBoolFlags = map[string]struct{}{
	"--force": {}, "-f": {}, "--include-deps": {}, "--include-apps": {},
	"--system-site-packages": {}, "--editable": {}, "-e": {},
	"--force-reinstall": {}, "--quiet": {}, "-q": {}, "--verbose": {}, "-v": {},
	"--global": {}, "--all": {},
}

// resolvePipxInstall reads pipx install/upgrade/inject/reinstall. A --spec
// value is the package; otherwise the positional arguments are. `pipx inject`
// names its venv first, which is not a package.
func resolvePipxInstall(command, dir string, args []string) Resolution {
	st := newPythonState(dir)
	var specs []string
	var positionals []string

	for i := 0; i < len(args); i++ {
		arg := args[i]
		if arg == "--" {
			positionals = append(positionals, args[i+1:]...)
			break
		}
		if !strings.HasPrefix(arg, "-") || arg == "-" {
			positionals = append(positionals, arg)
			continue
		}
		name, value, inline := strings.Cut(arg, "=")
		takeValue := func() (string, bool) {
			if inline {
				return value, true
			}
			if i+1 >= len(args) {
				return "", false
			}
			i++
			return args[i], true
		}
		switch {
		case name == "--spec":
			spec, ok := takeValue()
			if !ok {
				st.addReason("a pipx --spec option without a package")
				return st.resolution(command, "arguments")
			}
			specs = append(specs, spec)
		case name == "--inject":
			pkg, ok := takeValue()
			if !ok {
				st.addReason("a pipx --inject option without a package")
				return st.resolution(command, "arguments")
			}
			st.addInstallArgument(pkg, dir)
		case isOneOf(name, pipIndexFlags):
			st.addIndexSignal()
			if !inline {
				i++
			}
		case isOneOf(name, pipxValueFlags), isOneOf(name, pipValueFlags):
			if !inline {
				i++
			}
		case isOneOf(name, pipxBoolFlags), isOneOf(name, pipBoolFlags):
			// Boolean: no value follows.
		default:
			st.addReason("a pipx " + command + " option the resolver does not recognize")
			return st.resolution(command, "arguments")
		}
	}

	if len(specs) > 0 {
		for _, spec := range specs {
			st.addInstallArgument(spec, dir)
		}
	} else {
		if command == "inject" && len(positionals) > 0 {
			// The first positional is the venv to inject into.
			positionals = positionals[1:]
		}
		for _, pkg := range positionals {
			st.addInstallArgument(pkg, dir)
		}
	}
	if command == "upgrade" || command == "reinstall" {
		if len(specs) == 0 && len(positionals) == 0 && len(st.unresolved) == 0 {
			st.addReason("pipx " + command + " without package names reads the installed inventory, which the guard does not keep")
		}
	}
	return st.resolution(command, "arguments")
}

// isOneOf reports whether name is a key of one of the maps.
func isOneOf(name string, sets ...map[string]struct{}) bool {
	for _, set := range sets {
		if _, ok := set[name]; ok {
			return true
		}
	}
	return false
}
