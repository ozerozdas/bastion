// Package guard implements the install-time guard (#206): a read-only
// inventory of the editor extensions and MCP servers installed on this
// machine, and (in later milestones) a package-manager shim that checks what
// is about to install before it runs.
//
// Everything here reads local files and matches against the local malware
// index. Nothing in this package executes what it reads, and nothing makes a
// network call.
package guard

import (
	"time"

	"github.com/ozerozdas/bastion/internal/malwaredb"
)

// DefaultStaleAfter is how old the cached index may be before an entry that
// did not match is reported as stale instead of clean. A match always counts,
// however old the index is: staleness only changes how a miss is treated.
const DefaultStaleAfter = 7 * 24 * time.Hour

// IndexStaleness reports whether an index built at builtAt is older than limit
// as of now, together with its age. A zero builtAt means there is no cached
// index, so nothing is stale: those entries are unchecked, not stale.
func IndexStaleness(builtAt, now time.Time, limit time.Duration) (stale bool, age time.Duration) {
	if builtAt.IsZero() {
		return false, 0
	}
	age = now.Sub(builtAt)
	if age < 0 {
		// A cache stamped in the future is clock skew, not evidence of age.
		age = 0
	}
	return age > limit, age
}

// Inventory kinds.
const (
	KindExtension = "extension"
	KindMCP       = "mcp"
)

// Editor names for the Code-family editors the inventory reads. They are the
// stable identifiers the table and JSON report carry, independent of the
// editor's marketing name.
const (
	EditorVSCode   = "vscode"
	EditorCursor   = "cursor"
	EditorWindsurf = "windsurf"
	EditorVSCodium = "vscodium"
	// EditorCustom labels a root the user passed with --extensions-root.
	EditorCustom = "custom"
)

// EditorRoot is one editor's extensions directory.
type EditorRoot struct {
	// Editor is one of the Editor constants.
	Editor string `json:"editor"`
	// Path is the directory that holds extensions.json.
	Path string `json:"path"`
}

// OSV ecosystems the inventory resolves to. They are the raw dataset strings,
// not Trivy scanner names, so the index key matches exactly. The OSSF records
// file extensions under "VSCode" and "VSCode:https://open-vsx.org"; those
// exact values are what the index is keyed on (internal/malwaredb/index.go).
const (
	// EcosystemVSCode is the VS Code Marketplace ecosystem.
	EcosystemVSCode = "VSCode"
	// EcosystemOpenVSX is the Open VSX ecosystem used by VSCodium and other
	// Code forks.
	EcosystemOpenVSX = "VSCode:https://open-vsx.org"
	// EcosystemNPM is the npm registry (also what npx and bunx run).
	EcosystemNPM = "npm"
	// EcosystemPyPI is Python's package index (also what uvx and pipx run).
	EcosystemPyPI = "PyPI"
)

// PkgSpec is one package to match against the malware index.
type PkgSpec struct {
	Ecosystem string
	Name      string
	Version   string
}

// InventoryEntry is one installed thing that can be matched: an editor
// extension or the package behind an MCP server.
type InventoryEntry struct {
	// Kind is KindExtension or KindMCP.
	Kind string
	// Editor is the Code-family editor the extension belongs to. It is empty
	// for MCP entries, which come from client configs rather than a root.
	Editor string
	// Source names the file or directory the entry was read from.
	Source string
	// Ecosystem is the raw OSV ecosystem, or empty when the entry could not
	// be resolved to a package.
	Ecosystem string
	// Name is the package name. For an unresolved MCP server it is the
	// server's name from the config, so the report can still name it.
	Name string
	// Version is the resolved package version, when the source pins one.
	Version string
	// Enabled is the extension's enabled state from extensions.json. It is
	// nil for MCP entries, which have no such state. A disabled extension is
	// still listed: it is still on disk and can be re-enabled.
	Enabled *bool
	// Unresolved explains why an MCP server's command could not be resolved
	// to a package. It is empty for a resolved entry.
	Unresolved string
}

// ReviewSignal is a read-only observation that deserves review but is not a
// malware match. It never blocks by itself.
type ReviewSignal struct {
	Level   string `json:"level"` // "warn"
	Message string `json:"message"`
}

// Verdict is the guard's decision for one package-manager invocation.
type Verdict struct {
	Proceed bool
	Blocked bool
	// Checked is false when the index was unavailable, so "clean" and
	// "could not check" stay distinguishable.
	Checked bool
	Stale   bool
	Matches []malwaredb.Match
	Signals []ReviewSignal
	Reason  string
}

// InventoryRecord is one row of the inventory report: the entry, whether the
// index could be checked, and the advisories naming it.
type InventoryRecord struct {
	Kind       string            `json:"kind"`
	Editor     string            `json:"editor,omitempty"`
	Source     string            `json:"source"`
	Name       string            `json:"name"`
	Version    string            `json:"version,omitempty"`
	Ecosystem  string            `json:"ecosystem,omitempty"`
	Enabled    *bool             `json:"enabled,omitempty"`
	Unresolved string            `json:"unresolved,omitempty"`
	Checked    bool              `json:"checked"`
	Matches    []malwaredb.Match `json:"matches,omitempty"`
}

// InventoryReport is the read-only result of `bastion guard inventory`.
type InventoryReport struct {
	// ExtensionRoots are the editor roots the report read, in scan order. A
	// root that does not exist is skipped rather than listed.
	ExtensionRoots []EditorRoot `json:"extension_roots,omitempty"`
	// IndexEnabled is the stored malware-index opt-in.
	IndexEnabled bool `json:"index_enabled"`
	// IndexBuiltAt is when the cached index snapshot was built, empty when
	// there is no cache.
	IndexBuiltAt string `json:"index_built_at,omitempty"`
	// IndexStale is true when the cached index is older than DefaultStaleAfter,
	// so an entry that did not match is stale rather than clean. A match still
	// counts.
	IndexStale bool `json:"index_stale"`
	// IndexAge is how old the cached index was at report time, empty when
	// there is no cache.
	IndexAge string            `json:"index_age,omitempty"`
	Entries  []InventoryRecord `json:"entries"`
}
