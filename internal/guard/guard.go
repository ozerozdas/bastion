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
	"context"
	"fmt"
	"path/filepath"
	"sort"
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
	Proceed bool `json:"proceed"`
	Blocked bool `json:"blocked"`
	// Checked is false when the index was unavailable, so "clean" and
	// "could not check" stay distinguishable.
	Checked bool              `json:"checked"`
	Stale   bool              `json:"stale"`
	Matches []malwaredb.Match `json:"matches,omitempty"`
	Signals []ReviewSignal    `json:"signals,omitempty"`
	Reason  string            `json:"reason"`
}

// Options are the per-invocation choices of the shim. None of them is stored
// state.
type Options struct {
	// Strict fails closed on a missing or stale index.
	Strict bool
	// CI applies the CI default, which is also fail-closed.
	CI bool
	// NoStrict is an explicit --strict=false: it turns off the CI default
	// for this invocation without changing the environment. A known match
	// still blocks.
	NoStrict bool
	// StaleAfter is how old the cached index may be before a miss counts as
	// stale. Zero means DefaultStaleAfter.
	StaleAfter time.Duration
	// NoGuard skips the check entirely (escape hatch).
	NoGuard bool
	// Check prints the verdict without executing the package manager.
	Check bool
	// Now is the clock staleness is measured against; tests inject it.
	Now time.Time
}

// Request is one package-manager invocation to check. Args are the package
// manager's own arguments and are never rewritten.
type Request struct {
	// PM is the package manager binary to exec, for example "npm".
	PM string
	// Args are the package manager's arguments, unchanged.
	Args []string
	// Dir is the project directory the static pass and manifest resolution
	// read.
	Dir string
	// EditorRoots and MCPPaths are the inventory sources. Empty skips the
	// inventory.
	EditorRoots []EditorRoot
	MCPPaths    []string
	Options     Options
}

// ResolvedSpec is one requested package, with the source it was read from.
type ResolvedSpec struct {
	Ecosystem string `json:"ecosystem"`
	Name      string `json:"name"`
	Version   string `json:"version,omitempty"`
	Source    string `json:"source"`
}

// PackageMatch is one advisory that names one requested package or inventory
// entry, so the report can say which package matched.
type PackageMatch struct {
	Ecosystem string          `json:"ecosystem"`
	Name      string          `json:"name"`
	Version   string          `json:"version,omitempty"`
	Source    string          `json:"source"`
	Advisory  malwaredb.Match `json:"advisory"`
}

// IndexInfo is the malware index's state at check time, for the verdict report.
type IndexInfo struct {
	Enabled bool   `json:"enabled"`
	BuiltAt string `json:"built_at,omitempty"`
	Age     string `json:"age,omitempty"`
	Stale   bool   `json:"stale"`
	Error   string `json:"error,omitempty"`
}

// Result is the guard's complete answer for one invocation.
type Result struct {
	Command    string         `json:"command,omitempty"`
	Verdict    Verdict        `json:"verdict"`
	Index      IndexInfo      `json:"index"`
	Specs      []ResolvedSpec `json:"specs,omitempty"`
	Matches    []PackageMatch `json:"matches,omitempty"`
	Unresolved []string       `json:"unresolved,omitempty"`
}

// NPMFamily reports whether a package manager reads a node project: the
// manifest, a lockfile and the static pass are shared by npm, pnpm, Yarn and
// bun. The executors (npx, bunx) run one package and read no project, so they
// are not part of the family.
func NPMFamily(pm string) bool {
	switch pm {
	case "npm", "pnpm", "yarn", "bun":
		return true
	default:
		return false
	}
}

// Check runs the static pass, resolves what the invocation would install,
// matches those packages and the machine's resolved inventory against the
// index, and applies the fail policy. It reads only local files.
func Check(ctx context.Context, deps Deps, req Request) (Result, error) {
	if req.Options.NoGuard {
		return Result{Verdict: Decide(PolicyInput{NoGuard: true})}, nil
	}

	matcher := deps.Matcher
	if matcher == nil {
		matcher = nopMatcher{}
	}
	now := req.Options.Now
	if now.IsZero() {
		now = time.Now()
	}
	staleAfter := req.Options.StaleAfter
	if staleAfter <= 0 {
		staleAfter = DefaultStaleAfter
	}

	result := Result{Index: indexInfo(deps.Index, now, staleAfter)}
	incomplete := false
	if NPMFamily(req.PM) {
		// --prefix/-C/--dir/--cwd moves the project the invocation reads, so
		// the static pass reads the same directory as the manifest
		// resolution.
		result.Verdict.Signals = ScanProject(pmProjectDir(req.PM, req.Dir, req.Args))
	}
	// Resolve is empty for a command that installs nothing (npm run, pnpm
	// remove), so those proceed as "nothing to check".
	resolution := Resolve(req.PM, req.Dir, req.Args)
	result.Command = resolution.Command
	result.Unresolved = resolution.Unresolved
	// A resolver can meet an advisory signal while reading the command line or
	// a requirements file (an alternate package index, for example).
	result.Verdict.Signals = append(result.Verdict.Signals, resolution.Signals...)
	incomplete = resolution.Incomplete
	for _, spec := range resolution.Specs {
		result.Specs = append(result.Specs, ResolvedSpec{
			Ecosystem: spec.Ecosystem,
			Name:      spec.Name,
			Version:   spec.Version,
			Source:    resolution.Source,
		})
	}

	checks := 0
	checked := false
	advisories := make([]malwaredb.Match, 0)
	seenAdvisories := make(map[string]struct{})

	addMatch := func(spec ResolvedSpec, match malwaredb.Match) {
		result.Matches = append(result.Matches, PackageMatch{
			Ecosystem: spec.Ecosystem,
			Name:      spec.Name,
			Version:   spec.Version,
			Source:    spec.Source,
			Advisory:  match,
		})
		if _, duplicate := seenAdvisories[match.ID]; duplicate {
			return
		}
		seenAdvisories[match.ID] = struct{}{}
		advisories = append(advisories, match)
	}

	for _, spec := range result.Specs {
		matches, ok, err := matcher.MatchPackage(ctx, spec.Ecosystem, spec.Name, spec.Version)
		if err != nil {
			return result, fmt.Errorf("guard: match %s: %w", spec.Name, err)
		}
		checks++
		checked = checked || ok
		for _, match := range matches {
			addMatch(spec, match)
		}
	}

	entries, _ := ScanEditors(req.EditorRoots)
	entries = append(entries, ReadMCPServers(req.MCPPaths)...)
	records, err := MatchInventory(ctx, matcher, entries)
	if err != nil {
		return result, fmt.Errorf("guard: match inventory: %w", err)
	}
	for _, record := range records {
		if record.Unresolved != "" || record.Ecosystem == "" || record.Name == "" {
			continue
		}
		checks++
		checked = checked || record.Checked
		spec := ResolvedSpec{
			Ecosystem: record.Ecosystem,
			Name:      record.Name,
			Version:   record.Version,
			Source:    inventorySource(record),
		}
		for _, match := range record.Matches {
			addMatch(spec, match)
		}
	}

	sort.Slice(advisories, func(i, j int) bool { return advisories[i].ID < advisories[j].ID })
	signals := result.Verdict.Signals
	result.Verdict = Decide(PolicyInput{
		Matches:    advisories,
		Checked:    checked,
		Stale:      result.Index.Stale,
		Checks:     checks,
		Incomplete: incomplete,
		Strict:     req.Options.Strict,
		CI:         req.Options.CI,
		NoStrict:   req.Options.NoStrict,
	})
	result.Verdict.Signals = signals
	return result, nil
}

// indexInfo renders the cached index's state without any network call.
func indexInfo(status malwaredb.Status, now time.Time, staleAfter time.Duration) IndexInfo {
	info := IndexInfo{Enabled: status.Enabled, Error: status.Error}
	if status.BuiltAt.IsZero() {
		return info
	}
	stale, age := IndexStaleness(status.BuiltAt, now, staleAfter)
	info.BuiltAt = status.BuiltAt.UTC().Format(time.RFC3339)
	info.Age = age.Round(time.Minute).String()
	info.Stale = stale
	return info
}

// inventorySource labels where an inventory match came from, without repeating
// the client's whole path in a source label that may contain a home directory.
func inventorySource(record InventoryRecord) string {
	switch record.Kind {
	case KindExtension:
		return "extensions: " + record.Editor
	case KindMCP:
		return "mcp: " + filepath.Base(record.Source)
	default:
		return record.Source
	}
}

// nopMatcher is used when a caller supplies no index service. It reports the
// index as unchecked, so the policy fails open interactively and closed under
// --strict.
type nopMatcher struct{}

func (nopMatcher) MatchPackage(context.Context, string, string, string) ([]malwaredb.Match, bool, error) {
	return nil, false, nil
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
