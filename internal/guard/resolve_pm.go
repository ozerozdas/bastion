package guard

import (
	"os"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
)

// manager describes one node package manager's command line: the subcommands
// that install, the ones that fetch and run a package, and the option tables
// the resolver needs to tell a package name from a configuration value.
//
// The tables are deliberately conservative. An option absent from all of them
// makes the resolution incomplete rather than letting its value be read as a
// package name: a wrong package is worse than an honest "not checked".
type manager struct {
	name string
	// install are the subcommands that install what the command line names.
	install map[string]struct{}
	// fetch are the subcommands that fetch and run a package (pnpm dlx, yarn
	// dlx, bun x). They resolve like npx when the package is exact.
	fetch map[string]struct{}
	// nonInstallGlobal are the subcommands of `yarn global` that never
	// install; the rest is reported as incomplete.
	nonInstallGlobal map[string]struct{}
	// nonInstall are the subcommands known to neither install nor fetch a
	// package. Any other subcommand is reported as incomplete, because an
	// unknown one may fetch and run a package the guard never sees.
	nonInstall map[string]struct{}
	// prefixCommands run another command in every workspace (pnpm
	// recursive/m/multi). The nested command is resolved as the manager's
	// own, so a named package is still checked.
	prefixCommands map[string]struct{}
	// projectOnly are the subcommands that take no package arguments and
	// always install the project (bun ci, like npm ci).
	projectOnly map[string]struct{}
	// globalCommand reports whether install commands nest under `global`
	// (yarn global add).
	globalCommand bool
	// defaultInstall reports whether the manager with no subcommand installs
	// the project (yarn and bun do; pnpm prints help).
	defaultInstall bool
	// valueFlags take the next argument as a configuration value.
	valueFlags map[string]struct{}
	// packageValueFlags take package names as their value, so those names are
	// checked like positional arguments.
	packageValueFlags map[string]struct{}
	// boolFlags take no value.
	boolFlags map[string]struct{}
	// dirFlags move the project the invocation reads.
	dirFlags map[string]struct{}
	// lockfile is the text lockfile the resolver reads, empty when there is
	// none it can parse.
	lockfile string
	// parseLock turns the lockfile bytes into exact name → versions pins.
	parseLock func([]byte) (map[string][]string, bool)
}

// globalInstallFlags are the options that mark a global install for every
// manager that has them.
var globalInstallFlags = map[string]struct{}{
	"--global": {},
	"-g":       {},
}

// managedNonInstall are the package-manager subcommands known to neither
// install nor fetch a package. The list is deliberately explicit: a subcommand
// missing from it is reported as incomplete rather than forwarded unchecked,
// because `pnpm create`, `yarn create` and their like fetch and run a package.
// `create` and `init <pkg>` are handled before this table, as fetches.
var managedNonInstall = map[string]struct{}{
	"run": {}, "test": {}, "t": {}, "build": {}, "lint": {}, "start": {},
	"why": {}, "list": {}, "ls": {}, "info": {}, "outdated": {}, "audit": {},
	"config": {}, "help": {}, "remove": {}, "rm": {}, "unlink": {},
	"cache": {}, "pack": {}, "publish": {}, "bin": {}, "dir": {},
}

// pnpmManager is pnpm 10 (pnpm add/install/update, pnpm dlx, pnpm exec).
var pnpmManager = manager{
	name: "pnpm",
	install: map[string]struct{}{
		"add":     {},
		"install": {},
		"i":       {},
		"update":  {},
		"up":      {},
		"upgrade": {},
	},
	fetch: map[string]struct{}{
		"dlx":  {},
		"exec": {},
	},
	// pnpm recursive/m/multi run a nested command in every workspace.
	prefixCommands: map[string]struct{}{
		"recursive": {},
		"m":         {},
		"multi":     {},
	},
	nonInstall: managedNonInstall,
	valueFlags: map[string]struct{}{
		"--dir": {}, "-C": {}, "--registry": {}, "--filter": {}, "-F": {},
		"--filter-prod": {}, "--reporter": {}, "--loglevel": {}, "--config-dir": {},
		"--global-dir": {}, "--global-bin-dir": {}, "--state-dir": {},
		"--store-dir": {}, "--cache-dir": {}, "--virtual-store-dir": {},
		"--modules-dir": {}, "--network-concurrency": {}, "--child-concurrency": {},
		"--workspace-concurrency": {}, "--fetch-retries": {},
		"--fetch-retry-factor": {}, "--fetch-retry-mintimeout": {},
		"--fetch-retry-maxtimeout": {}, "--fetch-timeout": {},
		"--http-proxy": {}, "--https-proxy": {}, "--noproxy": {}, "--proxy": {},
		"--user-agent": {}, "--ca": {}, "--cafile": {}, "--cert": {}, "--key": {},
		"--resolution-mode": {}, "--node-linker": {}, "--package-import-method": {},
		"--save-prefix": {}, "--save-catalog-name": {}, "--tag": {}, "--otp": {},
		"--cpu": {}, "--os": {}, "--libc": {}, "--lockfile-dir": {}, "--depth": {},
		"--hoist-pattern": {}, "--public-hoist-pattern": {},
		"--changed-files-ignore-pattern": {}, "--allow-build": {},
	},
	packageValueFlags: map[string]struct{}{
		// pnpm 10's --allow-build names the packages allowed to run
		// postinstall scripts, the analogue of npm's --allow-scripts.
		"--allow-build": {},
	},
	boolFlags: map[string]struct{}{
		"--save-prod": {}, "-P": {}, "--save-dev": {}, "-D": {},
		"--save-optional": {}, "-O": {}, "--save-exact": {}, "-E": {},
		"--save-peer": {}, "--save-workspace-protocol": {},
		"--no-save-workspace-protocol": {}, "--save-catalog": {}, "--config": {},
		"--global": {}, "-g": {}, "--workspace": {}, "-w": {}, "--workspace-root": {},
		"--recursive": {}, "-r": {}, "--ignore-workspace": {}, "--ignore-scripts": {},
		"--ignore-pnpmfile": {}, "--fix-lockfile": {},
		"--merge-git-branch-lockfiles": {}, "--lockfile-only": {},
		"--frozen-lockfile": {}, "--no-frozen-lockfile": {},
		"--prefer-frozen-lockfile": {}, "--no-prefer-frozen-lockfile": {},
		"--prefer-offline": {}, "--prefer-online": {}, "--offline": {},
		"--force": {}, "-f": {}, "--prod": {}, "--dev": {}, "--optional": {},
		"--no-optional": {}, "--interactive": {}, "-i": {}, "--latest": {}, "-L": {},
		"--silent": {}, "--quiet": {}, "-q": {}, "--color": {}, "--no-color": {},
		"--use-stderr": {}, "--stream": {}, "--aggregate-output": {},
		"--parallel": {}, "--bail": {}, "--no-bail": {}, "--json": {}, "--long": {},
		"--parseable": {}, "--verbose": {}, "--help": {}, "-h": {}, "--version": {},
		"-v": {}, "--verify-store-integrity": {}, "--no-verify-store-integrity": {},
		"--dedupe-peer-dependents": {}, "--no-dedupe-peer-dependents": {},
		"--shamefully-hoist": {}, "--no-shamefully-hoist": {},
		"--strict-peer-dependencies": {}, "--no-strict-peer-dependencies": {},
		"--auto-install-peers": {}, "--no-auto-install-peers": {},
		"--side-effects-cache": {}, "--no-side-effects-cache": {},
		"--use-running-store-server": {}, "--no-use-running-store-server": {},
		"--ignore-compatibility-db": {}, "--no-ignore-compatibility-db": {},
		"--include-workspace-root": {},
	},
	dirFlags:  map[string]struct{}{"--dir": {}, "-C": {}},
	lockfile:  "pnpm-lock.yaml",
	parseLock: parsePNPMLock,
}

// yarnManager is Yarn classic and Berry together: both accept add/install/up,
// classic adds upgrade, and Berry adds dlx. `yarn global add` is a global
// install in both.
var yarnManager = manager{
	name: "yarn",
	install: map[string]struct{}{
		"add":     {},
		"install": {},
		"up":      {},
		"upgrade": {},
	},
	fetch: map[string]struct{}{
		"dlx": {},
	},
	nonInstallGlobal: map[string]struct{}{
		"bin": {}, "dir": {}, "ls": {}, "list": {}, "remove": {}, "rm": {},
	},
	nonInstall:     managedNonInstall,
	globalCommand:  true,
	defaultInstall: true,
	valueFlags: map[string]struct{}{
		"--use-yarnrc": {}, "--link-folder": {}, "--global-folder": {},
		"--modules-folder": {}, "--preferred-cache-folder": {}, "--cache-folder": {},
		"--mutex": {}, "--cwd": {}, "--proxy": {}, "--https-proxy": {},
		"--registry": {}, "--network-concurrency": {}, "--network-timeout": {},
		"--otp": {}, "--audit-level": {}, "--mode": {},
	},
	boolFlags: map[string]struct{}{
		"-v": {}, "--version": {}, "--no-default-rc": {}, "--verbose": {},
		"--offline": {}, "--prefer-offline": {}, "--enable-pnp": {}, "--pnp": {},
		"--disable-pnp": {}, "--strict-semver": {}, "--json": {},
		"--ignore-scripts": {}, "--har": {}, "--ignore-platform": {},
		"--ignore-engines": {}, "--ignore-optional": {}, "--force": {}, "-f": {},
		"--skip-integrity-check": {}, "--check-files": {}, "--no-bin-links": {},
		"--flat": {}, "--prod": {}, "--production": {}, "--no-lockfile": {},
		"--pure-lockfile": {}, "--frozen-lockfile": {}, "--update-checksums": {},
		"--link-duplicates": {}, "--silent": {}, "-s": {}, "--no-progress": {},
		"--non-interactive": {}, "--scripts-prepend-node-path": {},
		"--no-node-version-check": {}, "--focus": {}, "-W": {},
		"--ignore-workspace-root-check": {}, "-D": {}, "--dev": {}, "-P": {},
		"--peer": {}, "-O": {}, "--optional": {}, "-E": {}, "--exact": {}, "-T": {},
		"--tilde": {}, "-A": {}, "--audit": {}, "--emoji": {}, "--global": {},
		"-g": {}, "--immutable": {}, "--no-immutable": {}, "--immutable-cache": {},
		"--no-immutable-cache": {}, "--check-cache": {}, "--inline-builds": {},
		"--skip-builds": {}, "--compact": {}, "--help": {}, "-h": {},
	},
	dirFlags:  map[string]struct{}{"--cwd": {}},
	lockfile:  "yarn.lock",
	parseLock: parseYarnLock,
}

// bunManager is bun (bun add/install/update, bun x). bun with no subcommand
// installs the project, like plain `yarn`.
var bunManager = manager{
	name: "bun",
	install: map[string]struct{}{
		"add":     {},
		"a":       {},
		"install": {},
		"i":       {},
		"update":  {},
		"ci":      {},
	},
	fetch: map[string]struct{}{
		"x": {},
	},
	// bun ci installs the project from the lockfile and takes no package
	// arguments, exactly like npm ci.
	projectOnly: map[string]struct{}{
		"ci": {},
	},
	nonInstall:     managedNonInstall,
	defaultInstall: true,
	valueFlags: map[string]struct{}{
		"--config": {}, "-c": {}, "--ca": {}, "--cafile": {}, "--cache-dir": {},
		"--cwd": {}, "--backend": {}, "--registry": {},
		"--concurrent-scripts": {}, "--network-concurrency": {}, "--omit": {},
		"--linker": {}, "--minimum-release-age": {}, "--cpu": {}, "--os": {},
		"--target": {}, "--trust": {},
		// --filter names a workspace pattern; --env-file a path;
		// --minimum-release-age-excludes a package list. None of them is a
		// package to install.
		"--filter": {}, "--env-file": {}, "--minimum-release-age-excludes": {},
	},
	packageValueFlags: map[string]struct{}{
		// bun --trust adds the named packages to trustedDependencies and
		// installs them, so they are checked like positional arguments.
		"--trust": {},
	},
	boolFlags: map[string]struct{}{
		"-y": {}, "--yarn": {}, "-p": {}, "--production": {}, "--no-save": {},
		"--save": {}, "--dry-run": {}, "--frozen-lockfile": {},
		"--no-frozen-lockfile": {}, "-f": {}, "--force": {}, "--no-cache": {},
		"--silent": {}, "--quiet": {}, "--verbose": {}, "--no-progress": {},
		"--no-summary": {}, "--no-verify": {}, "--ignore-scripts": {},
		"--global": {}, "-g": {}, "--save-text-lockfile": {}, "--lockfile-only": {},
		"--help": {}, "-h": {}, "-d": {}, "--dev": {}, "--development": {},
		"--optional": {}, "--no-optional": {}, "--peer": {}, "--no-peer": {},
		"-E": {}, "--exact": {}, "-a": {}, "--analyze": {}, "--only-missing": {},
		"--no-install": {}, "--offline": {}, "--prefer-offline": {},
		"--version": {}, "--no-env-file": {}, "--use-system-ca": {},
		"--use-openssl-ca": {}, "--use-bundled-ca": {},
	},
	dirFlags:  map[string]struct{}{"--cwd": {}},
	lockfile:  "bun.lock",
	parseLock: parseBunLock,
}

// Resolve turns a package manager's command line into the package specs it
// would install. Executors (npx, bunx) resolve the single package they run.
// A manager this function does not know yields an empty resolution, which the
// policy reports as nothing to check.
func Resolve(pm, dir string, args []string) Resolution {
	switch pm {
	case "npm":
		return ResolveNPM(dir, args)
	case "pnpm":
		return resolveManaged(pnpmManager, dir, args)
	case "yarn":
		return resolveManaged(yarnManager, dir, args)
	case "bun":
		return resolveManaged(bunManager, dir, args)
	case "npx", "bunx":
		return ResolveExecutor(pm, args)
	case "pip":
		return ResolvePip(dir, args)
	case "uv":
		return ResolveUV(dir, args)
	case "pipx":
		return ResolvePipx(dir, args)
	case "uvx":
		return resolvePythonExecutor(pm, args)
	default:
		return Resolution{}
	}
}

// resolveManaged resolves one pnpm/yarn/bun invocation. The shape mirrors
// ResolveNPM: named packages win, a bare install reads the project, and
// anything the manager's option tables do not cover is incomplete.
func resolveManaged(m manager, dir string, args []string) Resolution {
	dir = projectDir(dir, args, m.dirFlags, m.valueFlags)
	command, rest, global, _, ambiguous, unknownOption := managerCommand(m, args)
	if unknownOption {
		return Resolution{
			Unresolved: []string{"a " + m.name + " option before the command is not recognized"},
			Incomplete: true,
		}
	}
	if command == "" {
		// No subcommand at all. `yarn` and `bun` install the project then;
		// pnpm prints its help.
		if m.defaultInstall && !printsVersionOrHelp(args) {
			return resolveManagedProject(m, dir, "install", ambiguous, nil)
		}
		return Resolution{}
	}

	// A global install never reads the project this command happens to run
	// in: with no package arguments there is nothing to install there, and
	// treating the working directory's dependencies as requested would both
	// over-report and hide a package an option swallowed.
	global = global || flagPresent(args, globalInstallFlags)
	ambiguousReason := []string(nil)
	if ambiguous {
		ambiguousReason = []string{"an option before the command may take a value"}
	}

	if m.globalCommand && command == "global" {
		return resolveGlobalCommand(m, dir, rest)
	}
	if command == "create" || command == "init" {
		// `pnpm create vite`, `yarn create vite` and `bun create vite`
		// fetch and run create-vite; a bare `init` only scaffolds locally.
		return resolveManagedInitializer(m, command, rest)
	}
	if m.name == "yarn" && command == "workspace" {
		return resolveYarnWorkspace(m, dir, rest)
	}
	if m.name == "yarn" && command == "workspaces" {
		return resolveYarnWorkspaces(m, dir, rest)
	}
	if _, prefix := m.prefixCommands[command]; prefix {
		return resolveManagedNested(m, dir, command, rest)
	}
	if _, fetch := m.fetch[command]; fetch {
		return resolveManagedFetch(command, rest)
	}
	if _, onlyProject := m.projectOnly[command]; onlyProject {
		if global {
			return Resolution{Command: command, Unresolved: ambiguousReason, Incomplete: ambiguous}
		}
		return resolveManagedProject(m, dir, command, ambiguous, ambiguousReason)
	}
	if _, installs := m.install[command]; !installs {
		return resolveManagedNonInstall(m, dir, command)
	}

	specs, unresolved := argumentSpecs(rest, m.valueFlags, m.packageValueFlags, m.boolFlags, managerArgumentSpec)
	if len(specs) == 0 && len(unresolved) == 0 {
		if global {
			return Resolution{Command: command, Unresolved: ambiguousReason, Incomplete: ambiguous}
		}
		return resolveManagedProject(m, dir, command, ambiguous, ambiguousReason)
	}
	return Resolution{
		Command:    command,
		Specs:      specs,
		Source:     "arguments",
		Unresolved: unresolved,
		Incomplete: len(unresolved) > 0 || ambiguous,
	}
}

// resolveManagedNonInstall forwards a subcommand that is known to install
// nothing. An unknown subcommand is incomplete instead of unchecked: `pnpm
// create`, `yarn create` and `bun create` are fetches, and a manager's own
// future subcommand may be one too. npm is deliberately not treated this way in
// ResolveNPM: its command surface is much larger (view, link, patch, pkg, …) and
// M1 forwards those, so switching only this family keeps the two paths honest
// about what each one knows.
//
// Two common unknown tokens do run something local rather than fetch a package:
// a package.json script (`pnpm dev`, `yarn tsc`, `bun dev`) and, for bun, an
// existing source file (`bun ./index.ts`). Both proceed with nothing to check.
// Everything else stays incomplete.
func resolveManagedNonInstall(m manager, dir, command string) Resolution {
	if _, known := m.nonInstall[command]; known {
		return Resolution{}
	}
	if runsProjectScript(dir, command) {
		return Resolution{}
	}
	if m.name == "bun" && isProjectFile(dir, command) {
		return Resolution{}
	}
	return Resolution{
		Command:    command,
		Unresolved: []string{m.name + " " + command + " is not checked by the guard"},
		Incomplete: true,
	}
}

// runsProjectScript reports whether name is a key of the project's package.json
// "scripts". The managers run these with the same first-token syntax as their
// own subcommands (`pnpm dev`, `yarn build`).
func runsProjectScript(dir, name string) bool {
	manifest, ok := readProjectManifest(dir)
	if !ok {
		return false
	}
	_, ok = manifest.Scripts[name]
	return ok
}

// isProjectFile reports whether name is an existing file in the project
// directory, which is what `bun <file>` executes. An absolute path is taken as
// it is; a relative one is looked up under dir.
func isProjectFile(dir, name string) bool {
	path := name
	if !filepath.IsAbs(path) {
		if dir == "" {
			return false
		}
		path = filepath.Join(dir, path)
	}
	info, err := os.Stat(path)
	return err == nil && !info.IsDir()
}

// resolveManagedNested resolves the command a prefix subcommand runs (pnpm
// recursive/m/multi, yarn workspace, yarn workspaces foreach). The nested
// command line is resolved as the manager's own, so a named package is checked.
// A bare install reads the root project, whose lockfile pins every workspace's
// packages, so the whole install set is visible from it.
func resolveManagedNested(m manager, dir, prefix string, nested []string) Resolution {
	res := resolveManaged(m, dir, nested)
	if res.Command != "" {
		res.Command = prefix + " " + res.Command
	} else if res.Source != "" || res.Incomplete {
		res.Command = prefix
	}
	return res
}

// resolveYarnWorkspace resolves `yarn workspace <name> <command…>`. The
// workspace name is a value, not a package, and the rest is the command Yarn
// reruns inside that workspace.
func resolveYarnWorkspace(m manager, dir string, rest []string) Resolution {
	if len(rest) == 0 || strings.HasPrefix(rest[0], "-") {
		return Resolution{
			Command:    "workspace",
			Unresolved: []string{"yarn workspace without a workspace name is not checked by the guard"},
			Incomplete: true,
		}
	}
	if len(rest) == 1 {
		return Resolution{
			Command:    "workspace",
			Unresolved: []string{"yarn workspace without a command is not checked by the guard"},
			Incomplete: true,
		}
	}
	return resolveManagedNested(m, dir, "workspace", rest[1:])
}

// resolveYarnWorkspaces resolves `yarn workspaces info|list` (read-only) and
// `yarn workspaces foreach [opts] <command…>`. Anything else is incomplete.
func resolveYarnWorkspaces(m manager, dir string, rest []string) Resolution {
	if len(rest) == 0 {
		return Resolution{
			Command:    "workspaces",
			Unresolved: []string{"yarn workspaces without a subcommand is not checked by the guard"},
			Incomplete: true,
		}
	}
	switch rest[0] {
	case "info", "list", "ls":
		return Resolution{}
	case "foreach":
		nested, ok := yarnForeachCommand(rest[1:])
		if !ok {
			return Resolution{
				Command:    "workspaces foreach",
				Unresolved: []string{"yarn workspaces foreach options are not recognized"},
				Incomplete: true,
			}
		}
		return resolveManagedNested(m, dir, "workspaces foreach", nested)
	default:
		return Resolution{
			Command:    "workspaces " + rest[0],
			Unresolved: []string{"yarn workspaces " + rest[0] + " is not checked by the guard"},
			Incomplete: true,
		}
	}
}

// yarnForeachCommand strips `yarn workspaces foreach`'s own options and returns
// the command they precede. An option it does not know makes the invocation
// unparseable rather than guessed.
func yarnForeachCommand(args []string) ([]string, bool) {
	valueFlags := map[string]struct{}{
		"-j": {}, "--jobs": {}, "--from": {}, "--since": {},
		"--include": {}, "--exclude": {}, "-x": {},
	}
	boolFlags := map[string]struct{}{
		"-A": {}, "--all": {}, "-R": {}, "--recursive": {}, "-W": {},
		"--worktree": {}, "-p": {}, "--parallel": {}, "-i": {}, "--interlaced": {},
		"-t": {}, "--topological": {}, "--topological-dev": {}, "--dry-run": {},
		"--no-private": {}, "-v": {}, "--verbose": {},
	}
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
		name, _, inline := strings.Cut(arg, "=")
		if _, takesValue := valueFlags[name]; takesValue {
			i++
			if !inline {
				i++
			}
			continue
		}
		if _, boolean := boolFlags[name]; boolean {
			i++
			continue
		}
		return nil, false
	}
	if i >= len(args) {
		return nil, false
	}
	return args[i:], true
}

// resolveManagedInitializer resolves `create <name>` and `init <name>`. Both
// fetch and run create-<name>; the initializer is checked at the exact version
// when one is pinned. A bare `init` (and `init -y`) only scaffolds a manifest
// locally and installs nothing.
func resolveManagedInitializer(m manager, command string, rest []string) Resolution {
	i := 0
	for i < len(rest) {
		arg := rest[i]
		if arg == "--" {
			i++
			break
		}
		if !strings.HasPrefix(arg, "-") || arg == "-" {
			break
		}
		switch arg {
		case "-h", "--help":
			return Resolution{}
		case "-y", "--yes", "-p", "--private":
			i++
			continue
		default:
			return Resolution{
				Command:    command,
				Unresolved: []string{"an option after `" + m.name + " " + command + "` is not recognized"},
				Incomplete: true,
			}
		}
	}
	if i >= len(rest) {
		// A bare create prints usage; a bare init scaffolds package.json.
		return Resolution{}
	}
	spec, reason := initializerSpec(rest[i])
	if reason != "" {
		return Resolution{
			Command:    command,
			Unresolved: []string{reason},
			Incomplete: true,
		}
	}
	return Resolution{Command: command, Specs: []PkgSpec{spec}, Source: "arguments"}
}

// initializerSpec maps an initializer name onto the package it fetches:
// `vite` is create-vite, `@scope` is @scope/create and `@scope/name` is
// @scope/create-name. Anything that is not a registry name cannot be checked.
func initializerSpec(arg string) (PkgSpec, string) {
	spec := strings.TrimSpace(arg)
	if spec == "" {
		return PkgSpec{}, "an empty initializer"
	}
	if nonRegistrySpec(spec) != "" {
		return PkgSpec{}, "an initializer that is not a registry package"
	}
	name, version, hasVersion := splitNpmAt(spec)
	if !hasVersion {
		name = spec
	}
	var pkg string
	if strings.HasPrefix(name, "@") {
		scope, rest, scoped := strings.Cut(name, "/")
		if scoped {
			pkg = scope + "/create-" + rest
		} else {
			pkg = scope + "/create"
		}
	} else {
		pkg = "create-" + name
	}
	if reason := invalidNPMName(pkg); reason != "" {
		return PkgSpec{}, "an initializer that is not a registry package"
	}
	return PkgSpec{Ecosystem: EcosystemNPM, Name: strings.ToLower(pkg), Version: exactNPMVersion(version)}, ""
}

// resolveGlobalCommand resolves `yarn global <command>`. Only add and the
// upgrade commands install; the rest is a known non-install. An unknown
// subcommand is incomplete, because it may fetch packages.
func resolveGlobalCommand(m manager, dir string, rest []string) Resolution {
	if len(rest) == 0 {
		return Resolution{}
	}
	if strings.HasPrefix(rest[0], "-") {
		return Resolution{
			Unresolved: []string{"an option after `" + m.name + " global` is not recognized"},
			Incomplete: true,
		}
	}
	command := rest[0]
	switch {
	case command == "add":
		if len(rest) == 1 {
			// `yarn global add` with nothing to add installs nothing.
			return Resolution{Command: "global add"}
		}
		// Prepend the flag so the shared resolver treats the subcommand as
		// the global install it is and never reads the project.
		return resolveManaged(m, dir, append([]string{"--global"}, rest...))
	case command == "upgrade" || command == "upgrade-interactive":
		if len(rest) == 1 {
			// Upgrading every installed global package cannot be resolved:
			// the guard has no global inventory to check.
			return Resolution{
				Command:    "global " + command,
				Unresolved: []string{m.name + " global " + command + " without package names is not checked by the guard"},
				Incomplete: true,
			}
		}
		return resolveManaged(m, dir, append([]string{"--global"}, rest...))
	case isGlobalNonInstall(m, command):
		return Resolution{}
	default:
		return Resolution{
			Command:    "global " + command,
			Unresolved: []string{m.name + " global " + command + " is not checked by the guard"},
			Incomplete: true,
		}
	}
}

// isGlobalNonInstall reports whether a `yarn global` subcommand is known not
// to install anything.
func isGlobalNonInstall(m manager, command string) bool {
	_, ok := m.nonInstallGlobal[command]
	return ok
}

// isManagedInstallCommand reports whether command installs packages.
func (m manager) isInstallCommand(command string) bool {
	_, ok := m.install[command]
	return ok
}

// managerCommand finds the subcommand, skipping the options that precede it.
// It mirrors npmInstallCommand: an unknown option is treated as boolean only
// when the next argument is unmistakably an install command, so the
// resolution knows it may have seen less than the whole command line.
func managerCommand(m manager, args []string) (command string, rest []string, global, ok, ambiguous, unknownOption bool) {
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
			i++
			continue
		}
		if _, takesValue := m.valueFlags[arg]; takesValue {
			i += 2
			continue
		}
		if _, boolean := m.boolFlags[arg]; boolean {
			i++
			continue
		}
		if i+1 < len(args) && (m.isInstallCommand(args[i+1]) ||
			(m.globalCommand && args[i+1] == "global")) {
			ambiguous = true
			i++
			continue
		}
		return "", nil, false, false, false, true
	}
	if i >= len(args) {
		return "", nil, flagPresent(args, globalInstallFlags), false, false, false
	}
	command = args[i]
	return command, args[i+1:], flagPresent(args[:i], globalInstallFlags), m.isInstallCommand(command), ambiguous, false
}

// resolveManagedFetch resolves a fetch-and-run subcommand (pnpm dlx/exec, yarn
// dlx, bun x) through the same executor resolver npx and bunx use, so a
// package the guard checks here is the one the inventory resolves elsewhere.
func resolveManagedFetch(command string, rest []string) Resolution {
	named, reason := npmSpec(rest)
	if reason != "" {
		return Resolution{
			Command:    command,
			Unresolved: []string{reason},
			Incomplete: true,
		}
	}
	spec, reason := executorPkgSpec(named)
	if reason != "" {
		return Resolution{
			Command:    command,
			Unresolved: []string{reason},
			Incomplete: true,
		}
	}
	return Resolution{Command: command, Specs: []PkgSpec{spec}, Source: "arguments"}
}

// resolveManagedProject lists what a bare install of the project installs. The
// lockfile pins every transitive dependency; a manifest dependency the
// lockfile does not pin is checked at its exact version when package.json
// gives one. A project whose lockfile is missing or unparseable is incomplete:
// without it the transitive dependencies are invisible.
func resolveManagedProject(m manager, dir, command string, ambiguous bool, reason []string) Resolution {
	res := Resolution{Command: command, Unresolved: reason, Incomplete: ambiguous}
	manifest, ok := readProjectManifest(dir)
	if !ok {
		// Nothing to install: an absent manifest is not an incomplete
		// resolution, it is an empty project.
		res.Source = "package.json"
		return res
	}
	pins, locked := readManagerPins(m, dir)
	res = projectResolution(command, manifest, pins)
	deps := manifestDependencies(manifest)
	// A lockfile that parses but pins nothing cannot vouch for a manifest
	// that names dependencies: either the file is a stub or its format moved
	// again, and treating it as authoritative would report a clean pass over
	// an invisible transitive set.
	if !locked || (len(pins) == 0 && len(deps) > 0) {
		reason := "the " + m.name +
			" lockfile is missing or unreadable, so transitive dependencies are not checked"
		if locked {
			reason = "the " + m.name +
				" lockfile pins no packages, so transitive dependencies are not checked"
		}
		res.Unresolved = append(res.Unresolved, reason)
		res.Incomplete = true
	}
	if ambiguous {
		res.Unresolved = append(res.Unresolved, reason...)
		res.Incomplete = true
	}
	return res
}

// readManagerPins reads the manager's text lockfile and returns the exact
// versions it pins. The bool reports whether the file was present and
// understood.
func readManagerPins(m manager, dir string) (map[string][]string, bool) {
	if dir == "" || m.lockfile == "" || m.parseLock == nil {
		return nil, false
	}
	data, ok := readCapped(filepath.Join(dir, m.lockfile), maxLockfileBytes)
	if !ok {
		return nil, false
	}
	return m.parseLock(data)
}

// managerArgumentSpec maps one install argument onto an exact npm package,
// reading Yarn's and pnpm's protocol forms: `name@npm:version` is the same
// package at that version, `alias@npm:real@version` installs real, and any
// other protocol (workspace:, link:, file:, patch:, git…) is not a registry
// package at all.
func managerArgumentSpec(arg string) (PkgSpec, string) {
	spec := strings.TrimSpace(arg)
	name, version, ok := splitNpmAt(spec)
	if !ok {
		return npmArgumentSpec(spec)
	}
	if rest, isNPMProtocol := strings.CutPrefix(version, "npm:"); isNPMProtocol {
		if innerName, innerVersion, hasVersion := splitNpmAt(rest); hasVersion {
			spec = innerName + "@" + innerVersion
		} else {
			spec = name + "@" + rest
		}
		return npmArgumentSpec(spec)
	}
	if isNonRegistryProtocol(version) {
		return PkgSpec{}, "a dependency that is not a registry package"
	}
	return npmArgumentSpec(spec)
}

// isNonRegistryProtocol reports whether a dependency's version part names a
// protocol other than the registry: a workspace link, a local file, a patch or
// a git/tarball URL.
func isNonRegistryProtocol(version string) bool {
	prefix, _, found := strings.Cut(version, ":")
	if !found {
		return false
	}
	switch prefix {
	case "workspace", "file", "link", "portal", "patch",
		"git", "git+https", "git+ssh", "github", "gitlab", "bitbucket", "gist",
		"ssh", "http", "https":
		return true
	default:
		return false
	}
}

// splitNpmAt splits a spec at its last "@", keeping a leading scope.
func splitNpmAt(spec string) (name, version string, ok bool) {
	at := strings.LastIndex(spec, "@")
	if at <= 0 {
		return spec, "", false
	}
	return spec[:at], spec[at+1:], true
}

// projectDir returns the project directory the invocation reads. A manager's
// --dir/--cwd option moves it, relative to dir unless absolute. The value of
// another option is skipped so a package or path named like a directory flag
// is not mistaken for the flag.
func projectDir(dir string, args []string, dirFlags, valueFlags map[string]struct{}) string {
	for i := 0; i < len(args); i++ {
		arg := args[i]
		if arg == "--" {
			break
		}
		if !strings.HasPrefix(arg, "-") || arg == "-" {
			continue
		}
		name, value, inline := strings.Cut(arg, "=")
		if _, moves := dirFlags[name]; moves {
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
		if _, takesValue := valueFlags[name]; takesValue && !inline {
			i++
		}
	}
	return dir
}

// pmProjectDir returns the project directory the static pass and the manager's
// resolution must read together, so both agree on which project is installed.
func pmProjectDir(pm, dir string, args []string) string {
	switch pm {
	case "pnpm":
		return projectDir(dir, args, pnpmManager.dirFlags, pnpmManager.valueFlags)
	case "yarn":
		return projectDir(dir, args, yarnManager.dirFlags, yarnManager.valueFlags)
	case "bun":
		return projectDir(dir, args, bunManager.dirFlags, bunManager.valueFlags)
	default:
		return npmProjectDir(dir, args)
	}
}

// flagPresent reports whether one of these options appears in args. A
// "=false" value does not count, so npm's --global=false stays a project
// install.
func flagPresent(args []string, names map[string]struct{}) bool {
	for _, arg := range args {
		name, value, inline := strings.Cut(arg, "=")
		if _, ok := names[name]; !ok {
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

// printsVersionOrHelp reports whether the command line asks for the manager's
// version or help. `bun` and `yarn` with no subcommand install the project,
// but `bun --version` must not be mistaken for that install.
func printsVersionOrHelp(args []string) bool {
	for _, arg := range args {
		switch arg {
		case "--version", "-v", "-V", "--help", "-h":
			return true
		}
	}
	return false
}

// sortSpecs orders specs by name then version, so a report is stable.
func sortSpecs(specs []PkgSpec) {
	sort.Slice(specs, func(i, j int) bool {
		if specs[i].Name != specs[j].Name {
			return specs[i].Name < specs[j].Name
		}
		return specs[i].Version < specs[j].Version
	})
}
