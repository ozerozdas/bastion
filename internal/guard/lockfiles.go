package guard

import (
	"encoding/json"
	"strings"

	"gopkg.in/yaml.v3"
)

// This file reads the pnpm, Yarn and bun lockfiles. Each parser returns exact
// name → versions pins; a format it does not understand yields false, and the
// caller then degrades to the manifest plus an incomplete resolution rather
// than pretending the transitive dependencies were checked.

// pnpmLock is the part of pnpm-lock.yaml the guard reads. Both pnpm 5-7
// (`/name/version`) and pnpm 8-10 (`name@version`) key every installed package
// version under packages, so the keys alone are the complete install set.
type pnpmLock struct {
	Packages map[string]yaml.Node `yaml:"packages"`
}

// parsePNPMLock returns the exact versions pnpm-lock.yaml pins, keyed by
// lower-case package name.
func parsePNPMLock(data []byte) (map[string][]string, bool) {
	var lock pnpmLock
	if err := yaml.Unmarshal(data, &lock); err != nil {
		return nil, false
	}
	pins := make(map[string][]string, len(lock.Packages))
	for key := range lock.Packages {
		name, version := pnpmLockKey(key)
		if name == "" || version == "" {
			continue
		}
		lower := strings.ToLower(name)
		pins[lower] = appendUniqueVersion(pins[lower], version)
	}
	return pins, true
}

// pnpmLockKey extracts the package and exact version a pnpm packages key
// names. The version drops pnpm's peer suffix, which is not part of the
// published version. An aliased or patched key is unwrapped to the registry
// package it actually installs.
func pnpmLockKey(key string) (name, version string) {
	key = strings.TrimSpace(key)
	if key == "" {
		return "", ""
	}
	if strings.HasPrefix(key, "/") {
		// pnpm 5-7: /name/version, or /@scope/name/version.
		trimmed := strings.TrimPrefix(key, "/")
		at := strings.LastIndex(trimmed, "/")
		if at <= 0 {
			return "", ""
		}
		name, version = trimmed[:at], trimmed[at+1:]
	} else {
		// pnpm 8-10: name@version, or @scope/name@version, with an optional
		// peer suffix in parentheses. The suffix is cut before the split
		// because it contains its own "@".
		if i := strings.IndexByte(key, '('); i >= 0 {
			key = key[:i]
		}
		var ok bool
		name, version, ok = registryDescriptor(key)
		if !ok {
			return "", ""
		}
	}
	name = strings.TrimSpace(name)
	if name == "" {
		return "", ""
	}
	return name, exactNPMVersion(cutPeerSuffix(version))
}

// cutPeerSuffix removes a pnpm peer suffix: "1.2.3(peer@1.0.0)" or
// "1.2.3_peer@1.0.0" both become "1.2.3".
func cutPeerSuffix(version string) string {
	if i := strings.IndexByte(version, '('); i >= 0 {
		version = version[:i]
	}
	if i := strings.IndexByte(version, '_'); i >= 0 {
		version = version[:i]
	}
	return version
}

// parseYarnLock returns the exact versions yarn.lock pins, in both the classic
// (v1) and Berry (v2+) formats. The two differ only in punctuation: a header
// line lists one or more `name@range` selectors, and the entry's `version`
// line carries the resolved version. No YAML parser is used because the header
// list of a classic entry is not YAML.
//
// Berry indents nothing that matters here, so a header is recognised by its
// shape rather than its column. An entry whose version cannot be read is
// counted: returning false makes the caller treat the lockfile as incomplete
// instead of quietly dropping that package from the checked set.
func parseYarnLock(data []byte) (map[string][]string, bool) {
	pins := make(map[string][]string)
	var selectors []string
	pending := false
	unreadable := 0
	finishEntry := func() {
		if pending {
			unreadable++
		}
		selectors = nil
		pending = false
	}

	for _, line := range strings.Split(string(data), "\n") {
		line = strings.TrimRight(line, "\r")
		trimmed := strings.TrimSpace(line)
		if trimmed == "" {
			continue
		}
		if isYarnSelectorLine(trimmed) {
			finishEntry()
			selectors = yarnSelectors(trimmed)
			pending = len(selectors) > 0
			continue
		}
		if len(selectors) == 0 {
			continue
		}
		version, ok := yarnVersion(trimmed)
		if !ok {
			continue
		}
		for _, selector := range selectors {
			name := yarnSelectorName(selector)
			if name == "" {
				continue
			}
			pins[name] = appendUniqueVersion(pins[name], version)
		}
		// One entry has one version; the rest of its lines (resolved,
		// integrity, dependencies) are not headers.
		selectors = nil
		pending = false
	}
	finishEntry()
	return pins, unreadable == 0
}

// isYarnSelectorLine reports whether a line is an entry header: one or more
// selectors, ending in a colon. It is shape-based so an indented header (which
// Berry tolerates) is still recognised, while an entry's own `version`,
// `resolved` or `dependencies` key is not mistaken for one.
func isYarnSelectorLine(trimmed string) bool {
	if !strings.HasSuffix(trimmed, ":") || !strings.Contains(trimmed, "@") {
		return false
	}
	key := strings.TrimSpace(strings.TrimSuffix(trimmed, ":"))
	key = strings.Trim(key, `"`)
	switch key {
	case "version", "resolved", "dependencies", "peerDependencies",
		"optionalDependencies", "integrity", "checksum", "resolution",
		"languageName", "linkType", "conditions", "bin", "os", "cpu":
		return false
	}
	// A selector always carries a version or protocol after its "@". A scoped
	// dependency key with no value (`"@scope/pkg":`) has no such part.
	if _, _, hasRange := splitRegistrySelector(key); !hasRange {
		return false
	}
	return true
}

// yarnSelectors splits an entry header into its selectors, trimming the
// trailing colon, the quotes and the separating commas.
func yarnSelectors(line string) []string {
	line = strings.TrimSuffix(strings.TrimSpace(line), ":")
	out := make([]string, 0, 2)
	for _, part := range strings.Split(line, ",") {
		part = strings.TrimSpace(part)
		part = strings.Trim(part, `"`)
		if part != "" {
			out = append(out, part)
		}
	}
	return out
}

// yarnVersion reads an entry's version line: `version "1.3.0"` (classic) or
// `version: 1.3.0` (Berry). A value that is not an exact version (a git
// resolution) yields false.
func yarnVersion(line string) (string, bool) {
	value := ""
	switch {
	case strings.HasPrefix(line, "version "):
		value = strings.TrimSpace(strings.TrimPrefix(line, "version "))
	case strings.HasPrefix(line, "version:"):
		value = strings.TrimSpace(strings.TrimPrefix(line, "version:"))
	default:
		return "", false
	}
	value = strings.Trim(value, `"`)
	exact := exactNPMVersion(value)
	if exact == "" {
		return "", false
	}
	return exact, true
}

// registryName returns the registry package a dependency descriptor installs.
// It is the one place the lockfile parsers and the manifest understand aliases
// and patches: `npm:<name>@<range>` and `patch:<name>@npm%3A<range>#<file>` both
// name the registry package inside the wrapper, and the name is lower-cased.
// Any other protocol (workspace, file, link, git, a URL) yields ok=false
// because it does not install a registry package.
func registryName(descriptor string) (string, bool) {
	name, _, ok := registryDescriptor(descriptor)
	return name, ok
}

// registryDescriptor unwraps a descriptor to the registry package and version
// range it installs. descriptor is a `name@range` selector, a bare protocol
// descriptor (`npm:name@range`, `patch:name@npm%3Arange#file`), or a bare name.
func registryDescriptor(descriptor string) (name, version string, ok bool) {
	descriptor = strings.TrimSpace(strings.Trim(descriptor, `"`))
	if descriptor == "" {
		return "", "", false
	}
	if rest, isPatch := strings.CutPrefix(descriptor, "patch:"); isPatch {
		// The patch path follows "#"; the target before it is the package.
		if i := strings.IndexByte(rest, '#'); i >= 0 {
			rest = rest[:i]
		}
		rest = strings.ReplaceAll(rest, "%3A", ":")
		rest = strings.ReplaceAll(rest, "%3a", ":")
		return registryDescriptor(rest)
	}
	if rest, isNPM := strings.CutPrefix(descriptor, "npm:"); isNPM {
		return registryDescriptor(rest)
	}

	name, spec, hasSpec := splitRegistrySelector(descriptor)
	if !hasSpec {
		if reason := invalidNPMName(name); reason != "" {
			return "", "", false
		}
		return strings.ToLower(name), "", true
	}
	if prefix, rest, isProtocol := strings.Cut(spec, ":"); isProtocol {
		switch prefix {
		case "npm":
			// `name@npm:<range>` keeps the name; `name@npm:<other>@<range>`
			// is an alias whose target names the package instead.
			if _, _, targetHasRange := splitRegistrySelector(rest); targetHasRange {
				return registryDescriptor(rest)
			}
			if reason := invalidNPMName(name); reason != "" {
				return "", "", false
			}
			return strings.ToLower(name), rest, true
		case "patch":
			return registryDescriptor(spec)
		default:
			return "", "", false
		}
	}
	if reason := invalidNPMName(name); reason != "" {
		return "", "", false
	}
	return strings.ToLower(name), spec, true
}

// splitRegistrySelector splits a selector at the "@" that begins its version,
// keeping a leading scope. Unlike splitNpmAt it does not take the last "@",
// because an alias target (`alias@npm:real@1.0.0`) has one of its own.
func splitRegistrySelector(selector string) (name, spec string, ok bool) {
	start := 0
	if strings.HasPrefix(selector, "@") {
		slash := strings.IndexByte(selector, '/')
		if slash < 0 {
			return selector, "", false
		}
		start = slash + 1
	}
	at := strings.IndexByte(selector[start:], '@')
	if at < 0 {
		return selector, "", false
	}
	at += start
	return selector[:at], selector[at+1:], true
}

// yarnSelectorName returns the package a selector names. A protocol selector
// (`workspace:`, `patch:`, `file:`, `https:`) does not name a registry package
// and yields empty; an alias (`alias@npm:real-name@1.0.0`) names the real
// package, which is what installs.
func yarnSelectorName(selector string) string {
	name, _ := registryName(selector)
	return name
}

// bunLock is the text bun lockfile (bun.lock, Bun 1.2+). Its packages map
// holds one entry per installed package, whose first element is the
// `name@version` it resolves to. Workspaces may carry their own packages map.
type bunLock struct {
	Packages   map[string][]json.RawMessage `json:"packages"`
	Workspaces map[string]bunLock           `json:"workspaces"`
}

// parseBunLock returns the exact versions bun.lock pins. bun.lock is JSONC
// (comments and trailing commas), so it is normalized before decoding.
// bun.lockb is a binary format and is deliberately never parsed.
func parseBunLock(data []byte) (map[string][]string, bool) {
	var lock bunLock
	if err := json.Unmarshal(stripJSONC(data), &lock); err != nil {
		return nil, false
	}
	pins := make(map[string][]string)
	collectBunPins(pins, lock)
	return pins, true
}

// collectBunPins walks a bun lockfile and its nested workspaces.
func collectBunPins(pins map[string][]string, lock bunLock) {
	for _, entry := range lock.Packages {
		if len(entry) == 0 {
			continue
		}
		var resolved string
		if err := json.Unmarshal(entry[0], &resolved); err != nil {
			continue
		}
		name, version, ok := registryDescriptor(resolved)
		if !ok {
			// A workspace, git or tarball entry is not a registry pin.
			continue
		}
		exact := exactNPMVersion(version)
		if exact == "" {
			continue
		}
		pins[name] = appendUniqueVersion(pins[name], exact)
	}
	for _, workspace := range lock.Workspaces {
		collectBunPins(pins, workspace)
	}
}

// stripJSONC removes // and /* */ comments and trailing commas from a JSONC
// document, leaving string contents untouched so a comment marker inside a URL
// or a name is not mistaken for syntax.
func stripJSONC(data []byte) []byte {
	return removeTrailingCommas(stripJSONCComments(data))
}

// stripJSONCComments removes comments from JSONC.
func stripJSONCComments(data []byte) []byte {
	out := make([]byte, 0, len(data))
	inString, escape := false, false
	for i := 0; i < len(data); i++ {
		c := data[i]
		if inString {
			out = append(out, c)
			switch {
			case escape:
				escape = false
			case c == '\\':
				escape = true
			case c == '"':
				inString = false
			}
			continue
		}
		switch c {
		case '"':
			inString = true
			out = append(out, c)
		case '/':
			if i+1 < len(data) && data[i+1] == '/' {
				for i < len(data) && data[i] != '\n' {
					i++
				}
				if i < len(data) {
					out = append(out, '\n')
				}
				continue
			}
			if i+1 < len(data) && data[i+1] == '*' {
				i += 2
				for i+1 < len(data) && (data[i] != '*' || data[i+1] != '/') {
					i++
				}
				i++ // move onto the closing '/', the loop moves past it
				continue
			}
			out = append(out, c)
		default:
			out = append(out, c)
		}
	}
	return out
}

// removeTrailingCommas drops a comma directly before a closing brace or
// bracket, skipping whitespace, outside strings.
func removeTrailingCommas(data []byte) []byte {
	out := make([]byte, 0, len(data))
	inString, escape := false, false
	for i := 0; i < len(data); i++ {
		c := data[i]
		if inString {
			out = append(out, c)
			switch {
			case escape:
				escape = false
			case c == '\\':
				escape = true
			case c == '"':
				inString = false
			}
			continue
		}
		if c == '"' {
			inString = true
			out = append(out, c)
			continue
		}
		if c == ',' {
			j := i + 1
			for j < len(data) && (data[j] == ' ' || data[j] == '\t' || data[j] == '\n' || data[j] == '\r') {
				j++
			}
			if j < len(data) && (data[j] == '}' || data[j] == ']') {
				continue
			}
		}
		out = append(out, c)
	}
	return out
}
