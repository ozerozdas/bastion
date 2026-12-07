package main

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"
	"text/tabwriter"
	"time"

	"github.com/spf13/cobra"

	"github.com/ozerozdas/bastion/internal/guard"
	"github.com/ozerozdas/bastion/internal/malwaredb"
)

// newGuardCmd is the install-time guard (#206). Milestone M0 ships the
// read-only inventory; the package-manager shim arrives in a later change.
func newGuardCmd(opts *rootOptions) *cobra.Command {
	cmd := &cobra.Command{
		Use:   "guard",
		Short: "Inspect the installed extension and MCP inventory",
		Long: "Report what is installed on this machine and match it against the local\n" +
			"malware index. The guard makes no network call of its own and never executes\n" +
			"what it reads.",
	}
	cmd.AddCommand(newGuardInventoryCmd(opts))
	return cmd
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
