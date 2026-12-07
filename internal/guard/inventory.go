package guard

import (
	"encoding/json"
	"io"
	"os"
	"path/filepath"
	"sort"
	"strings"
)

const (
	// maxManifestBytes bounds one extensions.json or package.json read. The
	// files are untrusted data: a larger one is skipped instead of parsed.
	maxManifestBytes = 4 << 20
	// maxMCPConfigBytes bounds one MCP client config read.
	maxMCPConfigBytes = 1 << 20
	// maxInventoryEntries bounds how many entries one reader returns, so a
	// hostile directory or config list cannot blow up the report.
	maxInventoryEntries = 10_000
)

// extensionRecord is one entry of a Code-family extensions.json. Only the
// fields that identify the extension and its disabled state are decoded.
type extensionRecord struct {
	Identifier struct {
		ID string `json:"id"`
	} `json:"identifier"`
	Version          string `json:"version"`
	RelativeLocation string `json:"relativeLocation"`
	Location         struct {
		Path string `json:"path"`
	} `json:"location"`
	Metadata struct {
		Disabled bool `json:"disabled"`
	} `json:"metadata"`
	Disabled bool  `json:"disabled"`
	Enabled  *bool `json:"enabled"`
}

// disabled reports whether the record marks the extension as disabled. VS Code
// keeps the authoritative state in its storage database, but the forks that
// write it into extensions.json do so through these fields; anything else is
// treated as enabled.
func (r extensionRecord) disabled() bool {
	if r.Disabled || r.Metadata.Disabled {
		return true
	}
	return r.Enabled != nil && !*r.Enabled
}

// extensionPackage is the subset of an extension's package.json the inventory
// needs. A manifest is untrusted: only these three fields are decoded.
type extensionPackage struct {
	Publisher string `json:"publisher"`
	Name      string `json:"name"`
	Version   string `json:"version"`
}

// DefaultEditorRoots returns the Code-family editors' extensions directories
// under home, in report order: VS Code, Cursor, Windsurf and VSCodium. An
// editor whose directory is absent is simply not installed; ScanEditors skips
// it rather than reporting it.
func DefaultEditorRoots(home string) []EditorRoot {
	if home == "" {
		return nil
	}
	return []EditorRoot{
		{Editor: EditorVSCode, Path: filepath.Join(home, ".vscode", "extensions")},
		{Editor: EditorCursor, Path: filepath.Join(home, ".cursor", "extensions")},
		{Editor: EditorWindsurf, Path: filepath.Join(home, ".windsurf", "extensions")},
		{Editor: EditorVSCodium, Path: filepath.Join(home, ".vscode-oss", "extensions")},
	}
}

// ScanEditors reads every root that exists and returns the entries together
// with the roots it read, in input order. A missing root is skipped silently:
// an editor the user does not have installed is not a reportable problem. The
// budgets and path rules of ReadEditors apply unchanged, per root.
func ScanEditors(roots []EditorRoot) (entries []InventoryEntry, scanned []EditorRoot) {
	entries = make([]InventoryEntry, 0)
	scanned = make([]EditorRoot, 0, len(roots))
	for _, root := range roots {
		if root.Path == "" {
			continue
		}
		info, err := os.Stat(root.Path)
		if err != nil || !info.IsDir() {
			continue
		}
		scanned = append(scanned, root)
		entries = append(entries, ReadEditors(root)...)
	}
	return entries, scanned
}

// ReadEditors lists the VS Code-family extensions installed in one editor
// root, enabled and disabled alike. It reads <root>/extensions.json for the
// installed set and each extension's package.json for the authoritative
// publisher, name and version; every entry carries the editor it came from.
//
// A missing or malformed file yields no entries rather than an error: the
// inventory is best-effort and a wrong default path must read as "not found".
// A disabled extension stays in the report (with Enabled false) because it is
// still on disk and a scan that hid it would understate what is installed.
// Nothing is executed.
func ReadEditors(root EditorRoot) []InventoryEntry {
	if root.Path == "" {
		return nil
	}
	data, ok := readCapped(filepath.Join(root.Path, "extensions.json"), maxManifestBytes)
	if !ok {
		return nil
	}
	var records []extensionRecord
	if err := json.Unmarshal(data, &records); err != nil {
		return nil
	}
	if len(records) > maxInventoryEntries {
		records = records[:maxInventoryEntries]
	}

	seen := make(map[string]struct{}, len(records))
	out := make([]InventoryEntry, 0, len(records))
	for _, record := range records {
		publisher, name := splitExtensionID(record.Identifier.ID)
		version := record.Version

		if rel := record.extensionDir(); rel != "" {
			if manifest, ok := readExtensionPackage(root.Path, rel); ok {
				if manifest.Publisher != "" {
					publisher = manifest.Publisher
				}
				if manifest.Name != "" {
					name = manifest.Name
				}
				if manifest.Version != "" {
					version = manifest.Version
				}
			}
		}
		if publisher == "" || name == "" {
			continue
		}

		identifier := publisher + "." + name
		if _, duplicate := seen[identifier]; duplicate {
			continue
		}
		seen[identifier] = struct{}{}
		enabled := !record.disabled()
		out = append(out, InventoryEntry{
			Kind:      KindExtension,
			Editor:    root.Editor,
			Source:    root.Path,
			Ecosystem: EcosystemVSCode,
			Name:      identifier,
			Version:   version,
			Enabled:   &enabled,
		})
		if len(out) == maxInventoryEntries {
			break
		}
	}

	sort.Slice(out, func(i, j int) bool { return out[i].Name < out[j].Name })
	return out
}

// extensionDir returns the extension's directory name, from relativeLocation
// or the location basename. A value that could escape root is rejected: the
// manifest may not point the reader at an arbitrary file.
func (r extensionRecord) extensionDir() string {
	rel := strings.TrimSpace(r.RelativeLocation)
	if rel == "" {
		rel = filepath.Base(r.Location.Path)
	}
	if rel == "" || rel == "." || rel == ".." {
		return ""
	}
	if filepath.IsAbs(rel) || strings.ContainsRune(rel, '/') || strings.ContainsRune(rel, '\\') {
		return ""
	}
	return rel
}

// splitExtensionID splits a VS Code identifier ("publisher.name") at the first
// dot. Publishers cannot contain dots; the extension name can.
func splitExtensionID(id string) (publisher, name string) {
	publisher, name, ok := strings.Cut(strings.TrimSpace(id), ".")
	if !ok {
		return "", ""
	}
	return publisher, name
}

// readExtensionPackage reads <root>/<rel>/package.json within the size budget.
// A missing, oversized or malformed manifest is reported as not found, so the
// caller falls back to the fields extensions.json carries.
func readExtensionPackage(root, rel string) (extensionPackage, bool) {
	data, ok := readCapped(filepath.Join(root, rel, "package.json"), maxManifestBytes)
	if !ok {
		return extensionPackage{}, false
	}
	var manifest extensionPackage
	if err := json.Unmarshal(data, &manifest); err != nil {
		return extensionPackage{}, false
	}
	return manifest, true
}

// mcpConfig is the mcpServers map of an MCP client config. Only command and
// args are decoded: env values (tokens and keys) are never read, printed or
// matched.
type mcpConfig struct {
	MCPServers map[string]mcpServer `json:"mcpServers"`
}

// mcpServer is one configured MCP server. The env field is deliberately not
// modelled.
type mcpServer struct {
	Command string   `json:"command"`
	Args    []string `json:"args"`
}

// ReadMCPServers lists the MCP servers configured in paths. Only each server's
// command and args are read, to recover the package it runs; env is never read.
//
// Missing, oversized or malformed files yield no entries rather than an error.
// A command the resolver cannot map exactly is reported as unresolved instead
// of guessed.
func ReadMCPServers(paths []string) []InventoryEntry {
	seenPaths := make(map[string]struct{}, len(paths))
	out := make([]InventoryEntry, 0)
	for _, path := range paths {
		if path == "" {
			continue
		}
		clean := filepath.Clean(path)
		if _, duplicate := seenPaths[clean]; duplicate {
			continue
		}
		seenPaths[clean] = struct{}{}

		data, ok := readCapped(clean, maxMCPConfigBytes)
		if !ok {
			continue
		}
		var config mcpConfig
		if err := json.Unmarshal(data, &config); err != nil {
			continue
		}
		names := make([]string, 0, len(config.MCPServers))
		for name := range config.MCPServers {
			names = append(names, name)
		}
		sort.Strings(names)

		for _, name := range names {
			server := config.MCPServers[name]
			entry := InventoryEntry{Kind: KindMCP, Source: clean}
			if spec, reason := resolveCommand(server.Command, server.Args); reason == "" {
				entry.Ecosystem = spec.Ecosystem
				entry.Name = spec.Name
				entry.Version = spec.Version
			} else {
				entry.Name = name
				entry.Unresolved = reason
			}
			out = append(out, entry)
			if len(out) == maxInventoryEntries {
				return out
			}
		}
	}
	return out
}

// resolveCommand maps an MCP server's command and args onto the package it
// runs, exactly as the design note allows: npx and bunx resolve to npm, uvx
// and `pipx run` to PyPI, with a pinned version when the argument carries one.
// Anything else, including an option this parser does not recognise, is left
// unresolved rather than guessed; reason is empty when the command resolved.
//
// The reason names only the command's basename. Raw arguments are never
// echoed: they may carry tokens or registry credentials, and the report is
// printed and copied into bug reports.
func resolveCommand(command string, args []string) (PkgSpec, string) {
	command = strings.TrimSpace(command)
	if command == "" {
		return PkgSpec{}, "no command"
	}
	base := filepath.Base(command)
	switch base {
	case "npx", "bunx":
		named, reason := npmSpec(args)
		if reason != "" {
			return PkgSpec{}, reason + ": " + base
		}
		name, version := splitNpmSpec(named)
		if name == "" {
			return PkgSpec{}, "no package argument: " + base
		}
		return PkgSpec{Ecosystem: EcosystemNPM, Name: name, Version: version}, ""
	case "uvx":
		named, reason := pythonSpec(args)
		if reason != "" {
			return PkgSpec{}, reason + ": " + base
		}
		name, version := splitPythonSpec(named)
		if name == "" {
			return PkgSpec{}, "no package argument: " + base
		}
		return PkgSpec{Ecosystem: EcosystemPyPI, Name: name, Version: version}, ""
	case "pipx":
		if len(args) == 0 || args[0] != "run" {
			return PkgSpec{}, "pipx is only resolved for `run`: " + base
		}
		named, reason := pythonSpec(args[1:])
		if reason != "" {
			return PkgSpec{}, reason + ": " + base
		}
		name, version := splitPythonSpec(named)
		if name == "" {
			return PkgSpec{}, "no package argument: " + base
		}
		return PkgSpec{Ecosystem: EcosystemPyPI, Name: name, Version: version}, ""
	default:
		return PkgSpec{}, "unsupported command: " + base
	}
}

// executorFlags is one executor's option table: the flags that consume the
// next argument, the flags that name the package, and the flags that take no
// value. Anything absent from all three is unknown and makes the command
// unresolved rather than guessing whether the next argument is its value.
type executorFlags struct {
	value       map[string]struct{}
	packageName map[string]struct{}
	boolean     map[string]struct{}
}

// npmExecutorFlags describes npx and bunx.
var npmExecutorFlags = executorFlags{
	value: map[string]struct{}{
		"--package":      {},
		"-p":             {},
		"--call":         {},
		"-c":             {},
		"--registry":     {},
		"--cache":        {},
		"--userconfig":   {},
		"--node-options": {},
		"--cwd":          {},
		"--shell":        {},
		"--workspace":    {},
		"-w":             {},
	},
	packageName: map[string]struct{}{
		"--package": {},
		"-p":        {},
	},
	boolean: map[string]struct{}{
		"-y":                       {},
		"--yes":                    {},
		"--no":                     {},
		"--quiet":                  {},
		"-q":                       {},
		"--no-install":             {},
		"--ignore-existing":        {},
		"--prefer-offline":         {},
		"--prefer-online":          {},
		"--offline":                {},
		"--foreground-scripts":     {},
		"--no-cache":               {},
		"--no-clean":               {},
		"--no-update":              {},
		"--no-audit":               {},
		"--no-fund":                {},
		"--no-shell":               {},
		"--include-workspace-root": {},
		"--bun":                    {},
		"--silent":                 {},
		"--verbose":                {},
		"--no-progress":            {},
		"--version":                {},
		"-v":                       {},
		"--help":                   {},
		"-h":                       {},
	},
}

// pythonExecutorFlags describes uvx and `pipx run`. The union is deliberate:
// the two accept overlapping option sets, and an option either accepts is
// known here. An option neither accepts stays unresolved.
var pythonExecutorFlags = executorFlags{
	value: map[string]struct{}{
		"--from":                {},
		"--spec":                {},
		"--python":              {},
		"-p":                    {},
		"--with":                {},
		"--index":               {},
		"--index-url":           {},
		"--extra-index-url":     {},
		"--find-links":          {},
		"--python-platform":     {},
		"--python-version":      {},
		"--pip-args":            {},
		"--directory":           {},
		"--project":             {},
		"--config-file":         {},
		"--python-preference":   {},
		"--color":               {},
		"--cache-dir":           {},
		"--index-strategy":      {},
		"--keyring-provider":    {},
		"--resolution":          {},
		"--prerelease":          {},
		"--exclude-newer":       {},
		"--link-mode":           {},
		"--allow-insecure-host": {},
		"--env-file":            {},
		"--preinstall":          {},
		"--venv":                {},
		"--backend":             {},
		"--no-binary":           {},
		"--only-binary":         {},
		"--upgrade-strategy":    {},
	},
	packageName: map[string]struct{}{
		"--from": {},
		"--spec": {},
	},
	boolean: map[string]struct{}{
		"--quiet":                {},
		"-q":                     {},
		"--verbose":              {},
		"-v":                     {},
		"--isolated":             {},
		"--no-cache":             {},
		"--refresh":              {},
		"--offline":              {},
		"--no-python-downloads":  {},
		"--no-project":           {},
		"--no-progress":          {},
		"--native-tls":           {},
		"--no-build":             {},
		"--no-build-isolation":   {},
		"--reinstall":            {},
		"--no-env-file":          {},
		"--no-config":            {},
		"--version":              {},
		"-V":                     {},
		"--help":                 {},
		"-h":                     {},
		"--editable":             {},
		"-e":                     {},
		"--system-site-packages": {},
		"--force":                {},
		"--include-deps":         {},
		"--compile":              {},
	},
}

// executorArgs is one parsed executor command line.
type executorArgs struct {
	// packages holds the values of the package-naming flags, in order.
	packages []string
	// positional holds the package positional, when there is one.
	positional []string
}

// parseExecutorArgs walks an executor command line, collecting the
// package-naming flag values and the first positional argument while skipping
// the values of flags that take one. It stops at the first positional: the
// rest of the line belongs to the executed binary, and reading it as a
// package would turn a program argument (a token, a URL) into the name shown
// in the report. Unknown options make the whole line unresolved.
func parseExecutorArgs(args []string, flags executorFlags) (executorArgs, string) {
	var out executorArgs
	for i := 0; i < len(args); i++ {
		arg := args[i]
		if arg == "--" {
			if len(out.packages) == 0 && len(out.positional) == 0 && i+1 < len(args) {
				out.positional = append(out.positional, args[i+1])
			}
			return out, ""
		}
		if !strings.HasPrefix(arg, "-") || arg == "-" {
			out.positional = append(out.positional, arg)
			return out, ""
		}
		if flag, value, inline := strings.Cut(arg, "="); inline {
			if _, ok := flags.packageName[flag]; ok {
				out.packages = append(out.packages, value)
				continue
			}
			if _, ok := flags.value[flag]; ok {
				continue
			}
			// An unknown inline option could be either kind; do not guess.
			return executorArgs{}, "unknown option"
		}
		if _, ok := flags.packageName[arg]; ok {
			if i+1 >= len(args) {
				return executorArgs{}, "no package argument"
			}
			out.packages = append(out.packages, args[i+1])
			i++
			continue
		}
		if _, ok := flags.value[arg]; ok {
			if i+1 < len(args) {
				i++
			}
			continue
		}
		if _, ok := flags.boolean[arg]; ok {
			continue
		}
		return executorArgs{}, "unknown option"
	}
	return out, ""
}

// npmSpec returns the package spec an npx/bunx command runs. An explicit
// --package wins, because the positional argument is then one of its binaries.
func npmSpec(args []string) (string, string) {
	parsed, reason := parseExecutorArgs(args, npmExecutorFlags)
	if reason != "" {
		return "", reason
	}
	return singleSpec(parsed)
}

// pythonSpec returns the package spec a uvx/pipx command runs, preferring an
// explicit --from/--spec for the same reason.
func pythonSpec(args []string) (string, string) {
	parsed, reason := parseExecutorArgs(args, pythonExecutorFlags)
	if reason != "" {
		return "", reason
	}
	return singleSpec(parsed)
}

// singleSpec picks the one package a command names. Several package flags, or
// no supported form at all, cannot be resolved to a single package.
func singleSpec(parsed executorArgs) (string, string) {
	switch len(parsed.packages) {
	case 0:
		if len(parsed.positional) == 0 {
			return "", "no package argument"
		}
		return parsed.positional[0], ""
	case 1:
		return parsed.packages[0], ""
	default:
		return "", "multiple package arguments"
	}
}

// splitNpmSpec splits "name@version". A scoped name keeps its leading "@", so
// "@scope/pkg@1.2.3" yields ("@scope/pkg", "1.2.3") and "@scope/pkg" yields no
// version.
func splitNpmSpec(spec string) (name, version string) {
	spec = strings.TrimSpace(spec)
	at := strings.LastIndex(spec, "@")
	if at <= 0 {
		return spec, ""
	}
	return spec[:at], spec[at+1:]
}

// splitPythonSpec splits a pinned PyPI requirement. Extras are dropped, an
// exact "==" pin becomes the version, and any other comparator is left
// unpinned rather than guessed. "name@version" (uv's form) is accepted too.
func splitPythonSpec(spec string) (name, version string) {
	spec = strings.TrimSpace(spec)
	if i := strings.IndexByte(spec, '['); i >= 0 {
		// Drop the extras group but keep a pin that follows it:
		// "pkg[cli]==2.0.0" becomes "pkg==2.0.0".
		if end := strings.IndexByte(spec[i:], ']'); end >= 0 {
			spec = spec[:i] + spec[i+end+1:]
		} else {
			spec = spec[:i]
		}
	}
	if i := strings.Index(spec, "=="); i > 0 {
		return strings.TrimSpace(spec[:i]), strings.TrimSpace(spec[i+2:])
	}
	if i := strings.IndexAny(spec, "<>=!~;"); i > 0 {
		// A range or environment marker: the package name is exact, the
		// version is not, so match version-less (all-versions advisories).
		return strings.TrimSpace(spec[:i]), ""
	}
	if at := strings.LastIndex(spec, "@"); at > 0 {
		return spec[:at], spec[at+1:]
	}
	return spec, ""
}

// readCapped reads a regular file up to limit bytes. Anything else — a
// missing file, a directory, an oversized or unreadable file — is reported as
// not found, so a caller never parses a partial document.
func readCapped(path string, limit int64) ([]byte, bool) {
	file, err := os.Open(path) // #nosec G304 -- local paths the user asked us to inventory
	if err != nil {
		return nil, false
	}
	defer func() { _ = file.Close() }()

	info, err := file.Stat()
	if err != nil || !info.Mode().IsRegular() || info.Size() > limit {
		return nil, false
	}
	data, err := io.ReadAll(io.LimitReader(file, limit))
	if err != nil {
		return nil, false
	}
	return data, true
}
