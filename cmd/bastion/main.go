// Command bastion is a local-first security center.
package main

import (
	"errors"
	"fmt"
	"github.com/ozerozdas/bastion/internal/guard"
	"log/slog"
	"os"

	"github.com/spf13/cobra"

	"github.com/ozerozdas/bastion/internal/app"
	"github.com/ozerozdas/bastion/internal/scanners/govulncheck"
)

// version is set at build time via -ldflags "-X main.version=...".
var version = "dev"

func main() {
	if err := newRootCmd().Execute(); err != nil {
		os.Exit(exitCode(err))
	}
}

// exitCode maps a command error onto the process status: 2 when a --fail-on
// threshold was breached, so CI can tell findings from a broken scan, 3 when
// the install-time guard blocked a package manager, and 1 for every other
// error.
func exitCode(err error) int {
	switch {
	case errors.Is(err, errFailOn):
		return 2
	case errors.Is(err, errGuardBlock):
		return 3
	default:
		var pmExit *guard.ExitError
		if errors.As(err, &pmExit) {
			return pmExit.Code
		}
		return 1
	}
}

// rootOptions holds the process configuration shared by every subcommand. The
// raw flag values are parsed by cobra; paths are resolved and logging is
// installed once, in the root's PersistentPreRunE.
type rootOptions struct {
	dataDir   string
	cacheDir  string
	logFormat string
	logLevel  string

	paths app.Paths

	// guardPMDeps overrides the shim's dependency wiring in tests. A nil
	// value uses newGuardPMDeps.
	guardPMDeps func(*rootOptions, string, guardShimOptions) (guardNPMDeps, error)

	// guardNPMDeps overrides the npm shim's dependency wiring in tests, the
	// npm-only form of guardPMDeps. A nil value falls back to guardPMDeps or,
	// when that is nil too, to newGuardPMDeps.
	guardNPMDeps func(*rootOptions, guardShimOptions) (guardNPMDeps, error)

	// guardRefreshDeps overrides `guard refresh`'s service wiring in tests, so
	// the refresh is exercised against an httptest snapshot server instead of
	// GitHub. A nil value uses newGuardRefreshDeps.
	guardRefreshDeps func(*rootOptions) (guardRefreshDeps, error)
}

func newRootCmd() *cobra.Command {
	return newRootCmdWithOptions(&rootOptions{})
}

// newRootCmdWithOptions builds the command tree around opts, so a test can
// inject the npm shim's dependencies without touching the real machine.
func newRootCmdWithOptions(opts *rootOptions) *cobra.Command {
	// Run every ancestor's PersistentPreRunE, so logging setup (ADR-001)
	// cannot be skipped by a subcommand that defines its own hook.
	cobra.EnableTraverseRunHooks = true

	// `bastion` with no subcommand runs the local server (§3: "serve (default)").
	serveOpts := &serveOptions{}
	root := &cobra.Command{
		Use:               "bastion",
		Short:             "Local-first security center",
		Long:              "Local-first security center.\n\nRun without a subcommand to start the local UI and API server.",
		SilenceUsage:      true,
		SilenceErrors:     false,
		Args:              cobra.NoArgs,
		PersistentPreRunE: opts.persistentPreRunE,
		RunE: func(cmd *cobra.Command, _ []string) error {
			serveOpts.paths = opts.paths
			return runServe(cmd, serveOpts, defaultServeDeps())
		},
	}
	addServeFlags(root, serveOpts)

	pf := root.PersistentFlags()
	pf.StringVar(&opts.dataDir, "data-dir", "",
		"data directory (default: <user config dir>/bastion; env "+app.EnvDataDir+")")
	pf.StringVar(&opts.cacheDir, "cache-dir", "",
		"cache directory (default: <user cache dir>/bastion; env "+app.EnvCacheDir+")")
	pf.StringVar(&opts.logFormat, "log-format", app.LogFormatText,
		"log format: "+app.LogFormatText+" or "+app.LogFormatJSON)
	pf.StringVar(&opts.logLevel, "log-level", "info",
		"log level: debug, info, warn or error")

	root.AddCommand(&cobra.Command{
		Use:   "version",
		Short: "Print the bastion version",
		RunE: func(cmd *cobra.Command, _ []string) error {
			_, err := fmt.Fprintln(cmd.OutOrStdout(), version)
			return err
		},
	})
	root.AddCommand(newServeCmd(opts))
	root.AddCommand(newMCPCmd(opts))
	root.AddCommand(newScanCmd(opts))
	root.AddCommand(newReportCmd(opts))
	root.AddCommand(newDoctorCmd(opts))
	root.AddCommand(newGuardCmd(opts))
	root.AddCommand(newUpdateCmd())
	// The hidden child the reachability enrichment re-execs itself with.
	root.AddCommand(newInternalGovulncheckCmd())
	return root
}

// persistentPreRunE resolves paths and installs bastion's logger before any
// subcommand does work. The logger install is load-bearing: Trivy's slog
// hijack (ADR-001) would otherwise swallow every bastion log line.
func (o *rootOptions) persistentPreRunE(cmd *cobra.Command, _ []string) error {
	// The internal analyzer child runs before any user configuration exists:
	// it needs neither paths nor logging, and must not fail because the data
	// directory is unavailable.
	if cmd.Name() == govulncheck.InternalCommand {
		return nil
	}

	paths, err := app.Resolve(app.Flags{DataDir: o.dataDir, CacheDir: o.cacheDir})
	if err != nil {
		return err
	}
	o.paths = paths

	if _, err := app.SetupLogging(cmd.ErrOrStderr(), app.LogConfig{
		Format: o.logFormat,
		Level:  o.logLevel,
	}); err != nil {
		return err
	}
	slog.Debug("paths resolved", "data_dir", paths.DataDir, "cache_dir", paths.CacheDir)
	return nil
}
