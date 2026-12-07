// Package guard implements the install-time guard (#206): a read-only
// inventory of the editor extensions and MCP servers installed on this
// machine, and (in later milestones) a package-manager shim that checks what
// is about to install before it runs.
//
// Everything here reads local files and matches against the local malware
// index. Nothing in this package executes what it reads, and nothing makes a
// network call.
package guard

import "github.com/ozerozdas/bastion/internal/malwaredb"

// Inventory kinds.
const (
	KindExtension = "extension"
	KindMCP       = "mcp"
)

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
	Level   string // "warn"
	Message string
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
	// ExtensionsRoot is the directory the extensions were read from.
	ExtensionsRoot string `json:"extensions_root,omitempty"`
	// IndexEnabled is the stored malware-index opt-in.
	IndexEnabled bool `json:"index_enabled"`
	// IndexBuiltAt is when the cached index snapshot was built, empty when
	// there is no cache.
	IndexBuiltAt string            `json:"index_built_at,omitempty"`
	Entries      []InventoryRecord `json:"entries"`
}
