package guard

import (
	"encoding/json"
	"path/filepath"
	"sort"
	"strconv"
	"strings"

	"golang.org/x/mod/semver"
)

const (
	// maxLockfileBytes bounds the package-lock.json read. Lockfiles are
	// untrusted but local data; a monorepo lock can be several megabytes, so
	// the budget is larger than a manifest's. An oversized lockfile degrades
	// to "no pins", never a partial parse.
	maxLockfileBytes = 32 << 20

	npmCICommand = "ci"
)

// npmInstallCommands are the npm subcommands that install the packages named
// on the command line or in package.json. Aliases beyond the three the design
// note names are deliberately absent: an alias this resolver does not know is
// reported as unresolved rather than guessed.
var npmInstallCommands = map[string]struct{}{
	"install": {},
	"i":       {},
	"add":     {},
	// update can move any dependency to a newer version, so it resolves like
	// a bare install: every package of the project.
	"update":  {},
	"up":      {},
	"upgrade": {},
}

// npmUncheckedFetchCommands fetch and run packages the guard does not resolve
// yet (npx-style execution). They are reported as incomplete: a warning
// interactively, a block under --strict or CI.
var npmUncheckedFetchCommands = map[string]struct{}{
	"exec": {},
	"x":    {},
}

// npmValueFlags take the next argument as their value, so that argument is not
// a package name. The list covers the flags that appear in an install command;
// an option absent from both tables makes the invocation unresolved instead of
// guessed.
var npmValueFlags = map[string]struct{}{
	"--prefix":                  {},
	"-C":                        {},
	"--registry":                {},
	"--userconfig":              {},
	"--globalconfig":            {},
	"--cache":                   {},
	"--loglevel":                {},
	"--location":                {},
	"--workspace":               {},
	"-w":                        {},
	"--omit":                    {},
	"--include":                 {},
	"--install-strategy":        {},
	"--tag":                     {},
	"--scope":                   {},
	"--otp":                     {},
	"--before":                  {},
	"--save-prefix":             {},
	"--node-options":            {},
	"--proxy":                   {},
	"--https-proxy":             {},
	"--noproxy":                 {},
	"--ca":                      {},
	"--cafile":                  {},
	"--cert":                    {},
	"--key":                     {},
	"--local-address":           {},
	"--maxsockets":              {},
	"--fetch-retries":           {},
	"--fetch-retry-factor":      {},
	"--fetch-retry-mintimeout":  {},
	"--fetch-retry-maxtimeout":  {},
	"--fetch-timeout":           {},
	"--user-agent":              {},
	"--access":                  {},
	"--auth-type":               {},
	"--depth":                   {},
	"--allow-directory":         {},
	"--allow-file":              {},
	"--allow-git":               {},
	"--allow-remote":            {},
	"--allow-scripts":           {},
	"--cpu":                     {},
	"--os":                      {},
	"--libc":                    {},
	"--min-release-age":         {},
	"--min-release-age-exclude": {},
}

// npmBoolFlags take no value, so the next argument may be a package name.
// npmPackageValueFlags take a list of package names as their value rather than
// configuration. npm 11's --allow-scripts is the one that does, and it is meant
// for exactly the global install (`npm install -g --allow-scripts esbuild`)
// where the package must not be swallowed. The other value flags take a
// registry URL, a path or one of npm's own "all"/"none"/"root" keywords, so
// reading their argument as a package name would check a package nobody asked
// to install.
var npmPackageValueFlags = map[string]struct{}{
	"--allow-scripts": {},
}

var npmBoolFlags = map[string]struct{}{
	"--save":                          {},
	"-S":                              {},
	"--save-dev":                      {},
	"-D":                              {},
	"--save-optional":                 {},
	"-O":                              {},
	"--save-peer":                     {},
	"--save-prod":                     {},
	"--save-exact":                    {},
	"-E":                              {},
	"--save-bundle":                   {},
	"-B":                              {},
	"--global":                        {},
	"-g":                              {},
	"--force":                         {},
	"-f":                              {},
	"--dry-run":                       {},
	"--no-save":                       {},
	"--package-lock":                  {},
	"--no-package-lock":               {},
	"--package-lock-only":             {},
	"--legacy-peer-deps":              {},
	"--strict-peer-deps":              {},
	"--prefer-offline":                {},
	"--prefer-online":                 {},
	"--offline":                       {},
	"--prefer-dedupe":                 {},
	"--audit":                         {},
	"--no-audit":                      {},
	"--fund":                          {},
	"--no-fund":                       {},
	"--ignore-scripts":                {},
	"--foreground-scripts":            {},
	"--background-scripts":            {},
	"--progress":                      {},
	"--no-progress":                   {},
	"--color":                         {},
	"--no-color":                      {},
	"--unicode":                       {},
	"--no-unicode":                    {},
	"--engine-strict":                 {},
	"--global-style":                  {},
	"--install-links":                 {},
	"--bin-links":                     {},
	"--no-bin-links":                  {},
	"--include-workspace-root":        {},
	"--workspaces":                    {},
	"--no-workspaces":                 {},
	"--json":                          {},
	"--long":                          {},
	"--parseable":                     {},
	"--quiet":                         {},
	"-q":                              {},
	"--silent":                        {},
	"--verbose":                       {},
	"--timing":                        {},
	"--update-notifier":               {},
	"--no-update-notifier":            {},
	"--production":                    {},
	"--optional":                      {},
	"--no-optional":                   {},
	"--dev":                           {},
	"--no-dev":                        {},
	"--strict-ssl":                    {},
	"--no-strict-ssl":                 {},
	"--strict-allow-scripts":          {},
	"--dangerously-allow-all-scripts": {},
	"--legacy-bundling":               {},
	"--yes":                           {},
	"-y":                              {},
	"--no":                            {},
	"--help":                          {},
	"-h":                              {},
	"--version":                       {},
	"-v":                              {},
}

// Resolution is what an npm invocation would install, as far as the guard can
// tell exactly. Command is empty when the invocation is not an install (for
// example `npm run build`).
type Resolution struct {
	Command string
	Specs   []PkgSpec
	// Source names where the specs came from: "arguments" or "package.json".
	Source string
	// Unresolved explains each requested package that could not be resolved
	// to an exact registry name, for example a git URL or a local path. The
	// original argument is never echoed: it may carry credentials.
	Unresolved []string
	// Incomplete is true when an unknown option or an unresolvable spec
	// stopped the resolver from seeing everything the invocation installs.
	// The specs it did resolve are still checked; the policy decides what an
	// incomplete resolution means.
	Incomplete bool
	// Signals are read-only observations the resolver met while reading the
	// command line or a requirements file, such as an alternate package index.
	// They never block by themselves.
	Signals []ReviewSignal
}

// ResolveNPM turns an npm command line into the package specs it would install.
// Packages named as arguments win; a bare `install`/`i`/`add` or `ci` resolves
// every package the project's package-lock.json installs (including transitive
// dependencies) plus any manifest dependency the lockfile does not pin.
// Anything it cannot map exactly is reported as unresolved, never guessed.
func ResolveNPM(dir string, args []string) Resolution {
	// --prefix/-C moves the project npm reads, so the manifest, lockfile and
	// static pass come from there rather than from the working directory.
	dir = npmProjectDir(dir, args)
	command, rest, ok, ambiguous, unknownOption := npmInstallCommand(args)
	if unknownOption {
		return Resolution{
			Unresolved: []string{"an npm option before the command is not recognized"},
			Incomplete: true,
		}
	}
	if !ok {
		if _, fetches := npmUncheckedFetchCommands[command]; fetches {
			return Resolution{
				Command:    command,
				Unresolved: []string{"npm " + command + " is not checked by the guard"},
				Incomplete: true,
			}
		}
		return Resolution{}
	}
	// A global install never reads the project this command happens to run in:
	// with no package arguments there is nothing to install there, and treating
	// the working directory's dependencies as requested would both over-report
	// and hide a package the option above swallowed.
	global := npmGlobalFlag(args)
	ambiguousReason := []string(nil)
	if ambiguous {
		ambiguousReason = []string{"an option before the command may take a value"}
	}

	if command == npmCICommand {
		if global {
			return Resolution{Command: command, Unresolved: ambiguousReason, Incomplete: ambiguous}
		}
		result := resolveFromProject(dir, command)
		result.Unresolved = append(result.Unresolved, ambiguousReason...)
		result.Incomplete = result.Incomplete || ambiguous
		return result
	}

	specs, unresolved := npmArgumentSpecs(rest)
	if len(specs) == 0 && len(unresolved) == 0 {
		if global {
			return Resolution{Command: command, Unresolved: ambiguousReason, Incomplete: ambiguous}
		}
		// A bare install: the packages come from the manifest in front of us.
		result := resolveFromProject(dir, command)
		result.Unresolved = append(result.Unresolved, ambiguousReason...)
		result.Incomplete = result.Incomplete || ambiguous
		return result
	}
	return Resolution{
		Command:    command,
		Specs:      specs,
		Source:     "arguments",
		Unresolved: unresolved,
		Incomplete: len(unresolved) > 0 || ambiguous,
	}
}

// npmInstallCommand finds the install subcommand, skipping the global options
// that precede it. It reports false for any other npm command, so a `run`,
// `test` or `publish` invocation is forwarded without a package check.
//
// ambiguous is true when an unknown option was treated as boolean because the
// next argument is unmistakably the install command: if the option really takes
// a value, that command was its value and the resolution saw less than the
// whole invocation.
func npmInstallCommand(args []string) (command string, rest []string, ok, ambiguous, unknownOption bool) {
	i := 0
	for i < len(args) {
		arg := args[i]
		if arg == "--" {
			i++
			break
		}
		if !strings.HasPrefix(arg, "-") || arg == "-" {
			break
		}
		if _, _, inline := strings.Cut(arg, "="); inline {
			// An inline value never consumes the next argument.
			i++
			continue
		}
		if _, takesValue := npmValueFlags[arg]; takesValue {
			i += 2
			continue
		}
		if _, boolean := npmBoolFlags[arg]; boolean {
			i++
			continue
		}
		// An unknown option could take a value, and swallowing the next
		// argument could move the install command. Treat it as boolean only
		// when the next argument is unmistakably the install command.
		if i+1 < len(args) && isNPMInstallCommand(args[i+1]) {
			ambiguous = true
			i++
			continue
		}
		return "", nil, false, false, true
	}
	if i >= len(args) {
		return "", nil, false, false, false
	}
	command = args[i]
	if command != npmCICommand && !isNPMInstallCommand(command) {
		return command, nil, false, false, false
	}
	return command, args[i+1:], true, ambiguous, false
}

func isNPMInstallCommand(command string) bool {
	_, ok := npmInstallCommands[command]
	return ok
}

// npmGlobalFlag reports whether the invocation is a global install. It scans
// every argument, because npm accepts -g/--global on either side of the
// command.
func npmGlobalFlag(args []string) bool {
	for _, arg := range args {
		name, value, inline := strings.Cut(arg, "=")
		if name != "--global" && name != "-g" {
			continue
		}
		if !inline {
			return true
		}
		enabled, err := strconv.ParseBool(value)
		if err == nil && enabled {
			return true
		}
	}
	return false
}

// npmProjectDir returns the project directory the invocation reads: npm's
// --prefix/-C changes it, relative to the working directory unless absolute. A
// value flag's argument is skipped so a package or path that happens to be
// named --prefix is not mistaken for the flag.
func npmProjectDir(dir string, args []string) string {
	for i := 0; i < len(args); i++ {
		arg := args[i]
		if arg == "--" {
			break
		}
		if !strings.HasPrefix(arg, "-") || arg == "-" {
			continue
		}
		name, value, inline := strings.Cut(arg, "=")
		if name == "--prefix" || name == "-C" {
			if !inline {
				if i+1 >= len(args) {
					break
				}
				value = args[i+1]
			}
			value = strings.TrimSpace(value)
			if value == "" {
				return dir
			}
			if filepath.IsAbs(value) {
				return filepath.Clean(value)
			}
			return filepath.Join(dir, value)
		}
		if _, takesValue := npmValueFlags[name]; takesValue && !inline {
			i++
		}
	}
	return dir
}

// npmArgumentSpecs reads the package positionals of an npm install command
// line with npm's option tables.
func npmArgumentSpecs(args []string) ([]PkgSpec, []string) {
	return argumentSpecs(args, npmValueFlags, npmPackageValueFlags, npmBoolFlags, npmArgumentSpec)
}

// argumentSpecs reads the package positionals of an install command line.
// Known flags and their values are skipped; an option the resolver does not
// know stops the walk, because its value could otherwise be read as a package
// name. The tables and the spec parser belong to the package manager, so each
// one's own option grammar is what decides.
func argumentSpecs(
	args []string,
	valueFlags, packageValueFlags, boolFlags map[string]struct{},
	parseSpec func(string) (PkgSpec, string),
) ([]PkgSpec, []string) {
	specs := make([]PkgSpec, 0, len(args))
	unresolved := make([]string, 0, 1)
	seen := make(map[string]struct{}, len(args))
	positional := false

	addSpec := func(spec PkgSpec) {
		key := spec.Name + "\x00" + spec.Version
		if _, duplicate := seen[key]; duplicate {
			return
		}
		seen[key] = struct{}{}
		specs = append(specs, spec)
	}
	add := func(arg string) {
		spec, reason := parseSpec(arg)
		if reason != "" {
			if !containsString(unresolved, reason) {
				unresolved = append(unresolved, reason)
			}
			return
		}
		addSpec(spec)
	}
	addPackageList := func(value string) {
		for _, token := range strings.Split(value, ",") {
			// A token that is not a registry package (a URL, a path, a
			// keyword such as "all") is not a package list entry.
			if spec, reason := parseSpec(strings.TrimSpace(token)); reason == "" {
				addSpec(spec)
			}
		}
	}

	for i := 0; i < len(args); i++ {
		arg := args[i]
		if positional {
			add(arg)
			continue
		}
		if arg == "--" {
			positional = true
			continue
		}
		if !strings.HasPrefix(arg, "-") || arg == "-" {
			add(arg)
			continue
		}
		if name, value, inline := strings.Cut(arg, "="); inline {
			if _, packages := packageValueFlags[name]; packages {
				addPackageList(value)
			}
			continue
		}
		if _, takesValue := valueFlags[arg]; takesValue {
			// A flag whose value is a package list still names packages to
			// check; a config value is only skipped.
			if _, packages := packageValueFlags[arg]; packages && i+1 < len(args) {
				addPackageList(args[i+1])
			}
			i++
			continue
		}
		if _, boolean := boolFlags[arg]; boolean {
			continue
		}
		unresolved = append(unresolved, "an option the resolver does not recognize")
		break
	}
	sortSpecs(specs)
	return specs, unresolved
}

// npmArgumentSpec maps one install argument onto an exact npm package. A
// version that is not an exact semantic version (a tag, range, or URL) leaves
// the version empty, so only all-versions advisories can match: the guard
// never pretends a range is a pin.
func npmArgumentSpec(arg string) (PkgSpec, string) {
	spec := strings.TrimSpace(arg)
	if spec == "" {
		return PkgSpec{}, "an empty package argument"
	}
	// npm aliases: `alias@npm:real-name@1.2.3` installs real-name.
	if i := strings.Index(spec, "@npm:"); i > 0 {
		spec = spec[i+len("@npm:"):]
	}
	if reason := nonRegistrySpec(spec); reason != "" {
		return PkgSpec{}, reason
	}

	name, version := splitNpmSpec(spec)
	name = strings.ToLower(strings.TrimSpace(name))
	if name == "" {
		return PkgSpec{}, "an empty package name"
	}
	if reason := invalidNPMName(name); reason != "" {
		return PkgSpec{}, reason
	}
	return PkgSpec{Ecosystem: EcosystemNPM, Name: name, Version: exactNPMVersion(version)}, ""
}

// nonRegistrySpec reports why a spec does not name a registry package. A git
// shorthand such as `user/repo` is accepted by npm but is not a registry name,
// and a URL or local path is not a package at all.
func nonRegistrySpec(spec string) string {
	lower := strings.ToLower(spec)
	for _, prefix := range []string{
		"git:", "git+", "github:", "gitlab:", "bitbucket:", "gist:",
		"ssh:", "file:", "link:", "workspace:", "portal:", "patch:",
		"http:", "https:",
	} {
		if strings.HasPrefix(lower, prefix) {
			return "a dependency that is not a registry package"
		}
	}
	if strings.HasPrefix(spec, ".") || strings.HasPrefix(spec, "/") ||
		strings.HasPrefix(spec, "~") || strings.Contains(spec, "\\") {
		return "a path that is not a registry package"
	}
	if !strings.HasPrefix(spec, "@") {
		// npm's GitHub shorthand: exactly one slash, no colon.
		parts := strings.Split(spec, "/")
		if len(parts) == 2 && parts[0] != "" && parts[1] != "" && !strings.Contains(spec, ":") {
			return "a git shorthand that is not a registry package"
		}
	}
	return ""
}

// invalidNPMName rejects a name that cannot be a registry package. The check is
// deliberately structural: the registry, not the guard, owns the full name
// grammar.
func invalidNPMName(name string) string {
	if strings.Count(name, "/") > 1 {
		return "a name that is not a registry package"
	}
	if strings.HasPrefix(name, "@") {
		scope, pkg, ok := strings.Cut(name, "/")
		if !ok || scope == "@" || pkg == "" {
			return "a scoped name without a package part"
		}
	} else if strings.Contains(name, "/") {
		return "a name that is not a registry package"
	}
	if strings.ContainsAny(name, " \t\r\n:#?") {
		return "a name that is not a registry package"
	}
	if strings.HasPrefix(name, ".") || strings.HasPrefix(name, "-") {
		return "a name that is not a registry package"
	}
	return ""
}

// validates an exact npm version: three numeric components, so a "1.2" range is
// not mistaken for a pin.
func isThreePartVersion(version string) bool {
	core := version
	if i := strings.IndexAny(core, "-+"); i >= 0 {
		core = core[:i]
	}
	parts := strings.Split(core, ".")
	if len(parts) != 3 {
		return false
	}
	for _, part := range parts {
		if part == "" {
			return false
		}
		for _, r := range part {
			if r < '0' || r > '9' {
				return false
			}
		}
	}
	return true
}

// exactNPMVersion returns the version when the specification pins one exactly,
// and empty otherwise. npm accepts a leading "v" and "=", which are stripped so
// the value compares with the dataset's plain versions.
func exactNPMVersion(version string) string {
	version = strings.TrimSpace(version)
	version = strings.TrimPrefix(version, "=")
	version = strings.TrimSpace(version)
	if version == "" {
		return ""
	}
	candidate := version
	if !strings.HasPrefix(candidate, "v") {
		candidate = "v" + candidate
	}
	if !semver.IsValid(candidate) || !isThreePartVersion(strings.TrimPrefix(candidate, "v")) {
		return ""
	}
	return strings.TrimPrefix(version, "v")
}

// projectManifest is the subset of package.json the guard reads. The scripts
// map is here because the static pass reads the same file.
type projectManifest struct {
	Dependencies         map[string]string `json:"dependencies"`
	DevDependencies      map[string]string `json:"devDependencies"`
	OptionalDependencies map[string]string `json:"optionalDependencies"`
	PeerDependencies     map[string]string `json:"peerDependencies"`
	Scripts              map[string]string `json:"scripts"`
}

// readProjectManifest reads <dir>/package.json within the manifest budget. A
// missing or malformed file is reported as not found, never an error.
func readProjectManifest(dir string) (projectManifest, bool) {
	if dir == "" {
		return projectManifest{}, false
	}
	data, ok := readCapped(filepath.Join(dir, "package.json"), maxManifestBytes)
	if !ok {
		return projectManifest{}, false
	}
	var manifest projectManifest
	if err := json.Unmarshal(data, &manifest); err != nil {
		return projectManifest{}, false
	}
	return manifest, true
}

// resolveFromProject lists every package the project installs: each package
// the lockfile pins, plus any manifest dependency the lockfile does not pin.
// A lockfile-pinned package is emitted at each version it installs, including
// nested and scoped transitive dependencies. For a manifest dependency the
// lockfile cannot pin, an exact package.json version is used and a range is
// left unpinned.
func resolveFromProject(dir, command string) Resolution {
	res := Resolution{Command: command, Source: "package.json"}
	manifest, ok := readProjectManifest(dir)
	if !ok {
		return res
	}
	pins := readLockfilePins(dir)
	res = projectResolution(command, manifest, pins)
	// Same rule as pnpm/yarn/bun: without lockfile pins the transitive set is
	// invisible, so a manifest with dependencies is not a complete resolution.
	if len(pins) == 0 && len(manifestDependencies(manifest)) > 0 {
		res.Unresolved = append(res.Unresolved,
			"the npm lockfile is missing, unreadable or pins no packages, so transitive dependencies are not checked")
		res.Incomplete = true
	}
	return res
}

// projectResolution lists every package a project installs: each package the
// lockfile pins, plus any manifest dependency the lockfile does not pin. It is
// the shared body of the npm and pnpm/yarn/bun project resolvers, so the
// managers agree on what a manifest contributes.
func projectResolution(command string, manifest projectManifest, pins map[string][]string) Resolution {
	res := Resolution{Command: command, Source: "package.json"}
	seen := make(map[string]struct{}, len(pins))
	add := func(name, version string) {
		name = strings.ToLower(name)
		key := name + "\x00" + version
		if _, duplicate := seen[key]; duplicate {
			return
		}
		seen[key] = struct{}{}
		res.Specs = append(res.Specs, PkgSpec{
			Ecosystem: EcosystemNPM,
			Name:      name,
			Version:   version,
		})
	}

	for name, versions := range pins {
		for _, version := range versions {
			add(name, version)
		}
	}
	// A dependency the lockfile does not pin still installs from
	// package.json, so keep it rather than dropping it from the check. An
	// alias or patch descriptor names a different registry package than the
	// manifest key, and that package is the one that installs.
	for _, dep := range manifestDependencies(manifest) {
		name, version := dep.name, exactNPMVersion(dep.spec)
		if innerName, innerVersion, ok := registryDescriptor(dep.name + "@" + dep.spec); ok {
			name, version = innerName, exactNPMVersion(innerVersion)
		}
		if len(pins[strings.ToLower(name)]) > 0 {
			continue
		}
		add(name, version)
	}

	sortSpecs(res.Specs)
	return res
}

// manifestDep is one dependency name and the specification package.json gives
// it.
type manifestDep struct {
	name string
	spec string
}

// manifestDependencies returns every dependency section npm installs, sorted by
// name so the report is stable. A name repeated across sections is kept once.
func manifestDependencies(manifest projectManifest) []manifestDep {
	seen := make(map[string]struct{})
	out := make([]manifestDep, 0, len(manifest.Dependencies))
	add := func(deps map[string]string) {
		for name, spec := range deps {
			if name == "" {
				continue
			}
			if _, duplicate := seen[name]; duplicate {
				continue
			}
			seen[name] = struct{}{}
			out = append(out, manifestDep{name: name, spec: spec})
		}
	}
	add(manifest.Dependencies)
	add(manifest.DevDependencies)
	add(manifest.OptionalDependencies)
	add(manifest.PeerDependencies)
	sort.Slice(out, func(i, j int) bool { return out[i].name < out[j].name })
	return out
}

// lockfile is the subset of package-lock.json the guard reads. Both lockfile
// v2/v3 (`packages`) and v1 (`dependencies`) are understood.
type lockfile struct {
	Packages     map[string]lockPackage    `json:"packages"`
	Dependencies map[string]lockDependency `json:"dependencies"`
}

type lockPackage struct {
	Version string `json:"version"`
}

type lockDependency struct {
	Version      string                    `json:"version"`
	Dependencies map[string]lockDependency `json:"dependencies"`
}

// readLockfilePins returns the exact versions package-lock.json pins, keyed by
// lower-case package name. A malformed or oversized lockfile yields no pins:
// the caller falls back to package.json rather than failing.
func readLockfilePins(dir string) map[string][]string {
	if dir == "" {
		return nil
	}
	data, ok := readCapped(filepath.Join(dir, "package-lock.json"), maxLockfileBytes)
	if !ok {
		return nil
	}
	var lock lockfile
	if err := json.Unmarshal(data, &lock); err != nil {
		return nil
	}

	pins := make(map[string][]string)
	for key, pkg := range lock.Packages {
		if pkg.Version == "" {
			continue
		}
		name := lockPackageName(key)
		if name == "" {
			continue
		}
		pins[strings.ToLower(name)] = appendUniqueVersion(pins[strings.ToLower(name)], pkg.Version)
	}
	if len(pins) == 0 {
		collectLockDependencies(pins, lock.Dependencies)
	}
	return pins
}

// lockPackageName extracts the package a lockfile v2/v3 `packages` key names,
// keeping the innermost name for a nested install.
func lockPackageName(key string) string {
	const marker = "node_modules/"
	index := strings.LastIndex(key, marker)
	if index < 0 {
		return ""
	}
	return key[index+len(marker):]
}

// collectLockDependencies walks a v1 lockfile's dependency tree.
func collectLockDependencies(pins map[string][]string, deps map[string]lockDependency) {
	for name, dep := range deps {
		if name == "" {
			continue
		}
		if dep.Version != "" {
			lower := strings.ToLower(name)
			pins[lower] = appendUniqueVersion(pins[lower], dep.Version)
		}
		collectLockDependencies(pins, dep.Dependencies)
	}
}

// appendUniqueVersion appends version unless it is already listed, so a
// lockfile that installs one name at several versions is checked at each one.
func appendUniqueVersion(versions []string, version string) []string {
	for _, existing := range versions {
		if existing == version {
			return versions
		}
	}
	return append(versions, version)
}

func containsString(list []string, value string) bool {
	for _, item := range list {
		if item == value {
			return true
		}
	}
	return false
}
