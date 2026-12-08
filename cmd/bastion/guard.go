package main

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"text/tabwriter"
	"time"

	"github.com/spf13/cobra"

	"github.com/ozerozdas/bastion/internal/guard"
	"github.com/ozerozdas/bastion/internal/malwaredb"
)

// errGuardBlock reports a verdict that blocked a package install. main maps it
// to exit code 3, separate from the --fail-on threshold's code 2.
var errGuardBlock = guard.ErrBlocked

// newGuardCmd is the install-time guard (#206). Milestone M0 shipped the
// read-only inventory; M1 adds the npm shim with the static pass, the match and
// the fail policy.
func newGuardCmd(opts *rootOptions) *cobra.Command {
	cmd := &cobra.Command{
		Use:   "guard",
		Short: "Inspect the installed inventory and guard package installs",
		Long: "Report what is installed on this machine and match it against the local\n" +
			"malware index, or run a package manager behind the guard. The guard makes no\n" +
			"network call of its own and never executes what it reads.",
	}
	cmd.AddCommand(newGuardInventoryCmd(opts))
	cmd.AddCommand(newGuardRefreshCmd(opts))
	for _, pm := range guardManagers {
		cmd.AddCommand(newGuardPMCmd(opts, pm))
	}
	return cmd
}

// guardManagers are the package managers and executors the shim supports.
var guardManagers = []string{
	"npm", "pnpm", "yarn", "bun", "npx", "bunx",
	"pip", "uv", "pipx", "uvx",
}

// newGuardInventoryCmd lists the VS Code-family extensions and the MCP servers
// configured on this machine, each with its malware-index match.
func newGuardInventoryCmd(opts *rootOptions) *cobra.Command {
	var (
		format         string
		extensionsRoot string
	)

	cmd := &cobra.Command{
		Use:   "inventory",
		Short: "List installed editor extensions and MCP servers",
		Long: "List the VS Code-family extensions and the configured MCP servers,\n" +
			"each matched against the local malware index. Disabled extensions are listed\n" +
			"with their state. The report is read-only: it never executes an extension or\n" +
			"an MCP command, and env values are never read.",
		Args: cobra.NoArgs,
		RunE: func(cmd *cobra.Command, _ []string) error {
			if format != "json" && format != "table" {
				return fmt.Errorf("guard inventory: unknown format %q (want json or table)", format)
			}
			deps, err := newGuardInventoryDeps(opts, extensionsRoot)
			if err != nil {
				return err
			}
			report, err := runGuardInventory(cmd.Context(), deps)
			if err != nil {
				return err
			}
			if format == "json" {
				return writeGuardInventoryJSON(cmd.OutOrStdout(), report)
			}
			return writeGuardInventoryTable(cmd.OutOrStdout(), report)
		},
	}

	cmd.Flags().StringVar(&format, "format", "table", "output format: table or json")
	cmd.Flags().StringVar(&extensionsRoot, "extensions-root", "",
		"read one extensions directory, labelled \"custom\" (default: VS Code, Cursor, Windsurf and VSCodium under <home>)")
	return cmd
}

// guardRefreshTimeout bounds a foreground index build. It matches the malware
// service's own download bound, so a refresh can never outlive one download.
const guardRefreshTimeout = 10 * time.Minute

// guardRefreshDeps is everything `guard refresh` needs. Tests point it at an
// httptest snapshot server and a fixture data dir instead of GitHub.
type guardRefreshDeps struct {
	service      *malwaredb.Service
	settingsPath string
	timeout      time.Duration
}

// newGuardRefreshCmd downloads and rebuilds the local malware index in the
// foreground, so CI can warm the cache before a strict guard invocation. It
// honours the stored opt-in setting and never enables the index itself.
func newGuardRefreshCmd(opts *rootOptions) *cobra.Command {
	var format string

	cmd := &cobra.Command{
		Use:   "refresh",
		Short: "Download and rebuild the local malware index now",
		Long: "Check the OSSF malicious-packages snapshot and, when it changed, download\n" +
			"and rebuild the local index. The index must already be enabled: refresh\n" +
			"reads the same opt-in setting as the UI and never turns it on. It is the\n" +
			"step a CI job runs before a strict guard invocation, so the guard has a\n" +
			"cache to match against instead of failing closed on a cold runner.\n\n" +
			"The download is the existing snapshot fetch ADR-008 documents: the dataset\n" +
			"commit lookup and, only when it moved, the archive. No package name leaves\n" +
			"the machine. A refresh inside the daily budget reuses the cached index and\n" +
			"reports it unchanged.",
		Args: cobra.NoArgs,
		RunE: func(cmd *cobra.Command, _ []string) error {
			if format != guard.FormatTable && format != guard.FormatJSON {
				return fmt.Errorf("guard refresh: unknown format %q (want json or table)", format)
			}
			depsFn := newGuardRefreshDeps
			if opts.guardRefreshDeps != nil {
				depsFn = opts.guardRefreshDeps
			}
			deps, err := depsFn(opts)
			if err != nil {
				return err
			}
			report, err := runGuardRefresh(cmd.Context(), deps)
			if err != nil {
				return err
			}
			if format == guard.FormatJSON {
				return writeGuardRefreshJSON(cmd.OutOrStdout(), report)
			}
			return writeGuardRefreshText(cmd.OutOrStdout(), report)
		},
	}

	cmd.Flags().StringVar(&format, "format", guard.FormatTable, "output format: table or json")
	return cmd
}

// newGuardRefreshDeps wires the malware-index service with the resolved paths.
// It performs no I/O beyond the service reading the stored setting.
func newGuardRefreshDeps(opts *rootOptions) (guardRefreshDeps, error) {
	return guardRefreshDeps{
		service:      newMalwareIndexService(opts.paths),
		settingsPath: filepath.Join(opts.paths.DataDir, malwareIndexSettingsFile),
		timeout:      guardRefreshTimeout,
	}, nil
}

// malwareIndexSettingsFile is the consent file the UI writes. The guard reads
// it and the GitHub Action writes it; naming it in the error is how a headless
// user enables the index without the UI.
const malwareIndexSettingsFile = "malware-index-settings.json"

// guardRefreshReport is `bastion guard refresh`'s output: the cached index the
// guard will now match against, and whether this run rebuilt it.
type guardRefreshReport struct {
	SHA         string `json:"sha"`
	BuiltAt     string `json:"built_at"`
	Count       int    `json:"count"`
	Packages    int    `json:"packages"`
	Unevaluable int    `json:"unevaluable"`
	Updated     bool   `json:"updated"`
}

// runGuardRefresh performs one foreground refresh. It refuses an index that is
// not enabled rather than quietly doing nothing, so a CI job cannot believe it
// warmed a cache it never downloaded.
func runGuardRefresh(ctx context.Context, deps guardRefreshDeps) (guardRefreshReport, error) {
	if deps.service == nil {
		return guardRefreshReport{}, errors.New("guard refresh: malware index service is not configured")
	}
	if !deps.service.Enabled() {
		return guardRefreshReport{}, fmt.Errorf(
			"guard refresh: the local malware index is off; enable it in the web UI (Settings → Malware index) "+
				"or write {\"enabled\": true} to %s", deps.settingsPath)
	}

	timeout := deps.timeout
	if timeout <= 0 {
		timeout = guardRefreshTimeout
	}
	refreshCtx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()

	before := deps.service.Snapshot()
	if err := deps.service.Refresh(refreshCtx); err != nil {
		return guardRefreshReport{}, fmt.Errorf("guard refresh: %w", err)
	}
	after := deps.service.Snapshot()
	if after.BuiltAt.IsZero() || !deps.service.HasCachedIndex() {
		return guardRefreshReport{}, errors.New("guard refresh: refresh finished without an index")
	}
	return guardRefreshReport{
		SHA:         after.SHA,
		BuiltAt:     after.BuiltAt.UTC().Format(time.RFC3339),
		Count:       after.Count,
		Packages:    after.Packages,
		Unevaluable: after.Unevaluable,
		Updated:     after.SHA != before.SHA || !after.BuiltAt.Equal(before.BuiltAt),
	}, nil
}

// writeGuardRefreshJSON prints the refreshed index as indented JSON.
func writeGuardRefreshJSON(w io.Writer, report guardRefreshReport) error {
	encoder := json.NewEncoder(w)
	encoder.SetIndent("", "  ")
	if err := encoder.Encode(report); err != nil {
		return fmt.Errorf("write guard refresh: %w", err)
	}
	return nil
}

// writeGuardRefreshText prints one line a CI log can grep.
func writeGuardRefreshText(w io.Writer, report guardRefreshReport) error {
	state := "up to date"
	if report.Updated {
		state = "updated"
	}
	if _, err := fmt.Fprintf(w, "malware index: %s %s, built %s, %d advisories over %d package names\n",
		state, report.SHA, report.BuiltAt, report.Count, report.Packages); err != nil {
		return fmt.Errorf("write guard refresh: %w", err)
	}
	return nil
}

// newGuardPMCmd runs one package manager or executor behind the guard. The
// guard's own flags come before the package manager command, so every argument
// after it is forwarded unchanged. The guard's --offline is the shim's, not the
// manager's: only npm keeps it in the forwarded argv, as M1 did.
func newGuardPMCmd(opts *rootOptions, pm string) *cobra.Command {
	cmd := &cobra.Command{
		Use:                pm + " [args...]",
		Short:              "Run " + pm + " behind the install-time guard",
		DisableFlagParsing: true,
		Args:               cobra.ArbitraryArgs,
		Long:               guardPMHelp(pm),
		RunE: func(cmd *cobra.Command, args []string) error {
			globalArgs, changed, err := stripGlobalFlags(opts, pm, args)
			if err != nil {
				return err
			}
			// The root hook ran before this subcommand's flags existed: cobra
			// never parsed them because the manager disables flag parsing.
			// Resolve the paths and install the logger again with what the
			// user wrote.
			if changed {
				if err := opts.persistentPreRunE(cmd, nil); err != nil {
					return err
				}
			}
			shim, forwarded, help, err := parseGuardShimArgsFor(pm, globalArgs)
			if err != nil {
				return err
			}
			if help {
				return cmd.Help()
			}
			depsFn := func(o *rootOptions, s guardShimOptions) (guardNPMDeps, error) {
				return newGuardPMDeps(pm, o, s)
			}
			switch {
			case opts.guardPMDeps != nil:
				depsFn = func(o *rootOptions, s guardShimOptions) (guardNPMDeps, error) {
					return opts.guardPMDeps(o, pm, s)
				}
			case pm == "npm" && opts.guardNPMDeps != nil:
				depsFn = opts.guardNPMDeps
			}
			deps, err := depsFn(opts, shim)
			if err != nil {
				return err
			}
			deps.out = cmd.OutOrStdout()
			deps.errOut = cmd.ErrOrStderr()
			return runGuardPM(cmd.Context(), pm, deps, shim, forwarded)
		},
	}
	return cmd
}

// guardPMHelp renders one manager's long help. The static pass and the
// project resolution belong to the managers that read a node project; the
// executors only run one package.
func guardPMHelp(pm string) string {
	long := "Check what a " + pm + " invocation would install, then run " + pm + " with\n" +
		"the original arguments.\n\n"
	switch pm {
	case "npm", "pnpm", "yarn", "bun":
		long += "The static pass reports install hooks, a project .npmrc that overrides the\n" +
			"registry or re-enables scripts, and git/tarball dependencies. The requested\n" +
			"packages and the machine's resolved extension/MCP inventory are matched\n" +
			"against the local malware index. A bare install reads the project's\n" +
			"package.json and its lockfile (package-lock.json, pnpm-lock.yaml, yarn.lock\n" +
			"or bun.lock); without a lockfile the transitive dependencies are unchecked\n" +
			"and the resolution is reported as incomplete.\n\n"
	case "npx", "bunx":
		long += "The package " + pm + " would fetch and run is matched against the local\n" +
			"malware index. An unknown option, no package, several packages or a\n" +
			"git/path argument is reported as incomplete, never guessed.\n\n"
	case "pip":
		long += "The packages " + pm + " would install are matched against the local malware\n" +
			"index. -r/--requirement files are read recursively within a budget; a -c\n" +
			"constraint file is read but never treated as an install; and a local\n" +
			"project argument contributes the dependencies its pyproject.toml declares.\n" +
			"Without a lockfile the transitive set is unchecked, so the resolution is\n" +
			"reported as incomplete. `python -m pip` bypasses the shim.\n\n"
	case "uv":
		long += "The packages " + pm + " would install are matched against the local malware\n" +
			"index. `uv pip install` follows pip's grammar; `uv add` checks its named\n" +
			"packages plus the full transitive set uv.lock pins; `uv sync` reads uv.lock.\n" +
			"A missing or unreadable lockfile, or one that pins nothing, is reported as\n" +
			"incomplete. `uv run` in a project syncs it, so it is checked like `uv sync`\n" +
			"(not with --no-sync or --no-project), plus --with packages and a script's\n" +
			"inline (PEP 723) dependencies. `uv venv --seed` checks pip, setuptools and\n" +
			"wheel. `uv lock` installs nothing and proceeds.\n\n"
	case "pipx", "uvx":
		long += "The package " + pm + " would install or run is matched against the local\n" +
			"malware index. pipx install/upgrade/inject check the packages they name;\n" +
			"`pipx run` and `uvx` check the one package they run, through the same\n" +
			"resolver the MCP inventory uses. An unknown option, no package, several\n" +
			"packages or a git/path argument is reported as incomplete, never guessed.\n\n"
	}
	long += "Guard flags must come before the " + pm + " command:\n" +
		"  --strict             fail closed on a missing or stale index, and in CI\n" +
		"  --strict=false       opt out of the CI default for this invocation (a match still blocks)\n" +
		"  --allow-stale <dur>  staleness threshold for a miss (default 168h)\n" +
		"  --offline            never trigger the background index refresh\n" +
		"  --no-guard           run " + pm + " unguarded (escape hatch)\n" +
		"  --check              print the verdict and exit without running " + pm + "\n" +
		"  --format table|json  verdict format for --check (default table)\n\n" +
		"A known malware match always blocks, even on a stale index. Without a match,\n" +
		"a missing or stale index, or an incomplete resolution, warns and proceeds\n" +
		"interactively; --strict or CI fails closed instead. A block exits 3 and never\n" +
		"runs " + pm + "."
	return long
}

// guardShimOptions are the per-invocation shim flags. None is stored state.
type guardShimOptions struct {
	strict     bool
	noStrict   bool
	staleAfter time.Duration
	offline    bool
	noGuard    bool
	check      bool
	format     string
}

// defaultGuardShimOptions is the interactive default: seven-day staleness,
// fail-open, table output.
func defaultGuardShimOptions() guardShimOptions {
	return guardShimOptions{
		staleAfter: guard.DefaultStaleAfter,
		format:     guard.FormatTable,
	}
}

// stripGlobalFlags removes bastion's persistent flags from the shim-prefix
// arguments and applies them to opts. The npm subcommand disables flag
// parsing, so cobra never consumes those flags: they arrive here either
// before `guard npm` or between `npm` and the npm command. They must not reach
// npm, which has no --data-dir.
//
// Only the shim prefix is read. It ends at the first non-flag argument,
// "--", a help flag, or an option the shim does not know; everything from
// there on is npm's and is forwarded untouched, so `npm install --data-dir D`
// still means npm's own flag.
func stripGlobalFlags(opts *rootOptions, pm string, args []string) (forwarded []string, changed bool, err error) {
	forwarded = make([]string, 0, len(args))
	for i := 0; i < len(args); i++ {
		arg := args[i]
		if arg == "--" || arg == "-h" || arg == "--help" ||
			arg == "-" || !strings.HasPrefix(arg, "-") {
			return append(forwarded, args[i:]...), changed, nil
		}

		name, value, inline := strings.Cut(arg, "=")
		var target *string
		switch name {
		case "--data-dir":
			target = &opts.dataDir
		case "--cache-dir":
			target = &opts.cacheDir
		case "--log-format":
			target = &opts.logFormat
		case "--log-level":
			target = &opts.logLevel
		}
		if target != nil {
			if !inline {
				if i+1 >= len(args) {
					return nil, false, fmt.Errorf("guard %s: %s needs a value", pm, name)
				}
				value = args[i+1]
				i++
			}
			*target = value
			changed = true
			continue
		}

		switch name {
		case "--strict", "--offline", "--no-guard", "--check":
			// A shim boolean: kept for parseGuardShimArgs.
			forwarded = append(forwarded, arg)
		case "--allow-stale", "--format":
			// A shim option with a value: keep the value with it so a value
			// that looks like a global flag is not misread.
			forwarded = append(forwarded, arg)
			if !inline && i+1 < len(args) {
				forwarded = append(forwarded, args[i+1])
				i++
			}
		default:
			// Not a shim flag: it and the rest are npm's.
			return append(forwarded, args[i:]...), changed, nil
		}
	}
	return forwarded, changed, nil
}

// parseGuardShimArgs reads the shim flags that precede the package manager
// command and returns the arguments to forward. An option the shim does not
// know ends the shim's flags: it and everything after it belong to npm.
// --offline is both a guard flag and an npm flag, so for npm it also stays in
// the forwarded arguments; for the other managers it is consumed as the guard's
// own flag and never reaches the manager's argv.
func parseGuardShimArgs(args []string) (opts guardShimOptions, forwarded []string, help bool, err error) {
	return parseGuardShimArgsFor("npm", args)
}

// parseGuardShimArgsFor reads the shim flags for one package manager, so an
// error names the command the user actually typed.
func parseGuardShimArgsFor(pm string, args []string) (opts guardShimOptions, forwarded []string, help bool, err error) {
	opts = defaultGuardShimOptions()
	prefix := make([]string, 0, 1)
	i := 0
	for i < len(args) {
		arg := args[i]
		if arg == "--" {
			return opts, append(prefix, args[i+1:]...), false, nil
		}
		if arg == "-h" || arg == "--help" {
			return opts, nil, true, nil
		}
		if !strings.HasPrefix(arg, "-") || arg == "-" {
			break
		}
		name, value, inline := strings.Cut(arg, "=")
		switch name {
		case "--strict", "--offline", "--no-guard", "--check":
			enabled := true
			if inline {
				parsed, parseErr := strconv.ParseBool(value)
				if parseErr != nil {
					return opts, nil, false, fmt.Errorf("guard %s: %s: %w", pm, name, parseErr)
				}
				enabled = parsed
			}
			switch name {
			case "--strict":
				opts.strict = enabled
				// An explicit --strict=false is the CI opt-out: it disables
				// the CI default without clearing the CI environment, which
				// the package manager would otherwise inherit.
				opts.noStrict = !enabled
			case "--offline":
				opts.offline = enabled
				// npm has its own --offline, so M1 kept the guard flag in
				// npm's argv. The other managers must resolve on the command
				// line as the user typed it: the guard's own flag is not one
				// of theirs, and injecting it changes what their resolver and
				// the manager itself see.
				if pm == "npm" {
					prefix = append(prefix, arg)
				}
			case "--no-guard":
				opts.noGuard = enabled
			case "--check":
				opts.check = enabled
			}
			i++
		case "--allow-stale":
			if inline {
				opts.staleAfter, err = parseStaleAfter(pm, value)
				if err != nil {
					return opts, nil, false, err
				}
				i++
				continue
			}
			rest := args[i+1:]
			if len(rest) == 0 {
				return opts, nil, false, fmt.Errorf("guard %s: --allow-stale needs a duration", pm)
			}
			opts.staleAfter, err = parseStaleAfter(pm, rest[0])
			if err != nil {
				return opts, nil, false, err
			}
			i += 2
		case "--format":
			if inline {
				if err := setGuardFormat(&opts, pm, value); err != nil {
					return opts, nil, false, err
				}
				i++
				continue
			}
			rest := args[i+1:]
			if len(rest) == 0 {
				return opts, nil, false, fmt.Errorf("guard %s: --format needs table or json", pm)
			}
			if err := setGuardFormat(&opts, pm, rest[0]); err != nil {
				return opts, nil, false, err
			}
			i += 2
		default:
			// Not a shim flag: it and the rest are npm's.
			return opts, append(prefix, args[i:]...), false, nil
		}
	}
	return opts, append(prefix, args[i:]...), false, nil
}

// parseStaleAfter validates the --allow-stale duration.
func parseStaleAfter(pm, value string) (time.Duration, error) {
	staleAfter, err := time.ParseDuration(value)
	if err != nil {
		return 0, fmt.Errorf("guard %s: --allow-stale: %w", pm, err)
	}
	if staleAfter < 0 {
		return 0, fmt.Errorf("guard %s: --allow-stale must not be negative", pm)
	}
	return staleAfter, nil
}

// setGuardFormat validates the report format for one package manager.
func setGuardFormat(opts *guardShimOptions, pm, value string) error {
	switch value {
	case guard.FormatTable, guard.FormatJSON:
		opts.format = value
		return nil
	default:
		return fmt.Errorf("guard %s: unknown format %q (want table or json)", pm, value)
	}
}

// guardNPMDeps is everything the package-manager shim reads and runs. Tests
// point it at fixture paths, a fake matcher, a fixed clock and a fake execer.
// The name is historic: the struct is shared by npm, pnpm, Yarn, bun, npx and
// bunx.
type guardNPMDeps struct {
	cwd         string
	editorRoots []guard.EditorRoot
	mcpPaths    []string
	matcher     guard.Matcher
	index       malwaredb.Status
	execer      guard.Execer
	out         io.Writer
	errOut      io.Writer
	now         time.Time
	ci          bool
}

// newGuardPMDeps resolves the default paths and wires the malware-index
// service for one package manager. With --offline it reads the snapshot only,
// so no refresh is triggered; otherwise Status starts the same daily-budgeted
// background refresh the rest of bastion uses, which never blocks the shim.
func newGuardPMDeps(pm string, opts *rootOptions, shim guardShimOptions) (guardNPMDeps, error) {
	home, err := os.UserHomeDir()
	if err != nil {
		return guardNPMDeps{}, fmt.Errorf("guard %s: resolve home directory: %w", pm, err)
	}
	configDir, err := os.UserConfigDir()
	if err != nil {
		return guardNPMDeps{}, fmt.Errorf("guard %s: resolve config directory: %w", pm, err)
	}
	cwd, err := os.Getwd()
	if err != nil {
		return guardNPMDeps{}, fmt.Errorf("guard %s: resolve working directory: %w", pm, err)
	}

	service := newMalwareIndexService(opts.paths)
	status := service.Snapshot()
	if !shim.offline {
		status = service.Status()
	}
	return guardNPMDeps{
		cwd:         cwd,
		editorRoots: guard.DefaultEditorRoots(home),
		mcpPaths:    guardMCPPaths(home, configDir, cwd),
		matcher:     service,
		index:       status,
		execer:      guard.SystemExecer{},
		now:         time.Now(),
		ci:          isCI(os.Getenv("CI")),
	}, nil
}

// runGuardPM builds the request and runs the shim for one package manager. The
// verdict goes to stdout for --check and to stderr otherwise, so an executed
// package manager owns stdout.
func runGuardPM(ctx context.Context, pm string, deps guardNPMDeps, shim guardShimOptions, args []string) error {
	out := deps.out
	if !shim.check {
		out = deps.errOut
	}
	req := guard.Request{
		PM:          pm,
		Args:        args,
		Dir:         deps.cwd,
		EditorRoots: deps.editorRoots,
		MCPPaths:    deps.mcpPaths,
		Options: guard.Options{
			Strict:     shim.strict,
			CI:         deps.ci,
			NoStrict:   shim.noStrict,
			StaleAfter: shim.staleAfter,
			NoGuard:    shim.noGuard,
			Check:      shim.check,
			Now:        deps.now,
		},
	}
	_, err := guard.Run(ctx, guard.Deps{
		Matcher: deps.matcher,
		Index:   deps.index,
		Execer:  deps.execer,
	}, req, out, shim.format)
	return err
}

// runGuardNPM runs npm behind the shim. It is the npm form of runGuardPM, kept
// for the npm-only tests.
func runGuardNPM(ctx context.Context, deps guardNPMDeps, shim guardShimOptions, args []string) error {
	return runGuardPM(ctx, "npm", deps, shim, args)
}

// isCI reports whether the environment is a CI run, which defaults to
// fail-closed. The values CI systems use for "off" are treated as interactive.
func isCI(value string) bool {
	switch strings.ToLower(strings.TrimSpace(value)) {
	case "", "0", "false", "no", "off":
		return false
	default:
		return true
	}
}

// guardInventoryDeps is everything the inventory reads. Tests point it at a
// fixture home, a fixed clock and a fake matcher instead of the real machine.
type guardInventoryDeps struct {
	editorRoots []guard.EditorRoot
	mcpPaths    []string
	matcher     guard.Matcher
	index       malwaredb.Status
	// now is the clock staleness is measured against, so a test can age the
	// index without touching the cache.
	now time.Time
}

// newGuardInventoryDeps resolves the default paths and wires the malware-index
// service. It performs no I/O beyond reading the stored setting and the cached
// index metadata; nothing is downloaded.
func newGuardInventoryDeps(opts *rootOptions, extensionsRoot string) (guardInventoryDeps, error) {
	home, err := os.UserHomeDir()
	if err != nil {
		return guardInventoryDeps{}, fmt.Errorf("guard inventory: resolve home directory: %w", err)
	}
	configDir, err := os.UserConfigDir()
	if err != nil {
		return guardInventoryDeps{}, fmt.Errorf("guard inventory: resolve config directory: %w", err)
	}
	cwd, err := os.Getwd()
	if err != nil {
		return guardInventoryDeps{}, fmt.Errorf("guard inventory: resolve working directory: %w", err)
	}
	var editorRoots []guard.EditorRoot
	if extensionsRoot == "" {
		editorRoots = guard.DefaultEditorRoots(home)
	} else {
		editorRoots = []guard.EditorRoot{{Editor: guard.EditorCustom, Path: extensionsRoot}}
	}

	service := newMalwareIndexService(opts.paths)
	return guardInventoryDeps{
		editorRoots: editorRoots,
		mcpPaths:    guardMCPPaths(home, configDir, cwd),
		matcher:     service,
		index:       service.Snapshot(),
		now:         time.Now(),
	}, nil
}

// guardMCPPaths returns the MCP client configs the inventory reads, in report
// order. Claude Desktop's config lives under os.UserConfigDir on every platform
// the design note names (macOS Application Support, Linux ~/.config, Windows
// %APPDATA%), so no per-OS switch is needed.
func guardMCPPaths(home, configDir, cwd string) []string {
	paths := make([]string, 0, 4)
	if configDir != "" {
		paths = append(paths, filepath.Join(configDir, "Claude", "claude_desktop_config.json"))
	}
	if cwd != "" {
		paths = append(paths, filepath.Join(cwd, ".mcp.json"))
	}
	if home != "" {
		paths = append(paths,
			filepath.Join(home, ".cursor", "mcp.json"),
			filepath.Join(home, ".codeium", "windsurf", "mcp_config.json"),
		)
	}
	return paths
}

// runGuardInventory reads the inventory and matches every resolved entry
// against the index. It never touches the network.
func runGuardInventory(ctx context.Context, deps guardInventoryDeps) (guard.InventoryReport, error) {
	entries, scanned := guard.ScanEditors(deps.editorRoots)
	entries = append(entries, guard.ReadMCPServers(deps.mcpPaths)...)

	records, err := guard.MatchInventory(ctx, deps.matcher, entries)
	if err != nil {
		return guard.InventoryReport{}, fmt.Errorf("guard inventory: %w", err)
	}

	report := guard.InventoryReport{
		ExtensionRoots: scanned,
		IndexEnabled:   deps.index.Enabled,
		Entries:        records,
	}
	if !deps.index.BuiltAt.IsZero() {
		now := deps.now
		if now.IsZero() {
			now = time.Now()
		}
		stale, age := guard.IndexStaleness(deps.index.BuiltAt, now, guard.DefaultStaleAfter)
		report.IndexBuiltAt = deps.index.BuiltAt.UTC().Format(time.RFC3339)
		report.IndexStale = stale
		report.IndexAge = age.Round(time.Minute).String()
	}
	return report, nil
}

// writeGuardInventoryJSON prints the report as indented JSON for scripting.
func writeGuardInventoryJSON(w io.Writer, report guard.InventoryReport) error {
	encoder := json.NewEncoder(w)
	encoder.SetIndent("", "  ")
	if err := encoder.Encode(report); err != nil {
		return fmt.Errorf("write guard inventory: %w", err)
	}
	return nil
}

// writeGuardInventoryTable prints the report as one table after a short index
// header and one line per scanned editor root.
func writeGuardInventoryTable(w io.Writer, report guard.InventoryReport) error {
	indexLine := "malware index: off (entries cannot be matched)"
	switch {
	case report.IndexEnabled && report.IndexBuiltAt != "" && report.IndexStale:
		indexLine = "malware index: on, built " + report.IndexBuiltAt +
			" (stale, " + report.IndexAge + " old: an entry that did not match is stale, not clean)"
	case report.IndexEnabled && report.IndexBuiltAt != "":
		indexLine = "malware index: on, built " + report.IndexBuiltAt
	case report.IndexEnabled:
		indexLine = "malware index: on, no cached index (entries are unchecked)"
	}
	if _, err := fmt.Fprintln(w, indexLine); err != nil {
		return fmt.Errorf("write guard inventory: %w", err)
	}
	if len(report.ExtensionRoots) == 0 {
		if _, err := fmt.Fprintln(w, "extensions: none found"); err != nil {
			return fmt.Errorf("write guard inventory: %w", err)
		}
	}
	for _, root := range report.ExtensionRoots {
		if _, err := fmt.Fprintf(w, "extensions: %s %s\n", root.Editor, root.Path); err != nil {
			return fmt.Errorf("write guard inventory: %w", err)
		}
	}
	if _, err := fmt.Fprintln(w); err != nil {
		return fmt.Errorf("write guard inventory: %w", err)
	}

	table := tabwriter.NewWriter(w, 0, 0, 2, ' ', 0)
	if _, err := fmt.Fprintln(table, "KIND\tEDITOR\tNAME\tVERSION\tENABLED\tSTATUS\tSOURCE"); err != nil {
		return fmt.Errorf("write guard inventory: %w", err)
	}
	for _, record := range report.Entries {
		if _, err := fmt.Fprintf(table, "%s\t%s\t%s\t%s\t%s\t%s\t%s\n",
			record.Kind, record.Editor, record.Name, record.Version, inventoryEnabled(record), inventoryStatus(record, report.IndexStale), record.Source); err != nil {
			return fmt.Errorf("write guard inventory: %w", err)
		}
	}
	if err := table.Flush(); err != nil {
		return fmt.Errorf("write guard inventory: %w", err)
	}
	return nil
}

// inventoryEnabled renders an extension's enabled state. MCP servers have no
// such state, so their column is empty rather than a misleading "yes".
func inventoryEnabled(record guard.InventoryRecord) string {
	if record.Enabled == nil {
		return ""
	}
	if *record.Enabled {
		return "yes"
	}
	return "no"
}

// inventoryStatus renders the index result of one inventory row: the advisory
// ids, "clean", "stale" when the index is old and the row did not match,
// "unchecked" when the index was unavailable, or the reason the entry could
// not be resolved. A match counts whatever the index's age.
func inventoryStatus(record guard.InventoryRecord, indexStale bool) string {
	if record.Unresolved != "" {
		return "unresolved (" + record.Unresolved + ")"
	}
	if len(record.Matches) > 0 {
		ids := make([]string, 0, len(record.Matches))
		for _, match := range record.Matches {
			ids = append(ids, match.ID)
		}
		return strings.Join(ids, ", ")
	}
	if record.Checked {
		if indexStale {
			return "stale"
		}
		return "clean"
	}
	return "unchecked"
}
