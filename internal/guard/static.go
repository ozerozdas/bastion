package guard

import (
	"path/filepath"
	"sort"
	"strings"
)

// maxNPMRCBytes bounds the project .npmrc read. The file is configuration, not
// content: a larger one is skipped rather than parsed.
const maxNPMRCBytes = 64 << 10

// ReviewSignal level for the static pass. Every static observation is advisory
// and never blocks by itself.
const levelWarn = "warn"

// installHooks are the package.json scripts npm runs around an install.
var installHooks = []string{"preinstall", "install", "postinstall"}

// ScanProject runs the read-only static pass over the project in dir: install
// hooks in package.json, a .npmrc that overrides the registry or re-enables
// install scripts, and dependencies that are git or tarball references rather
// than registry packages.
//
// It never executes anything. A missing or malformed file yields no signals,
// and signals are sorted by message so the report is stable. Static signals are
// advisory: they never block an install by themselves.
func ScanProject(dir string) []ReviewSignal {
	if dir == "" {
		return nil
	}
	signals := make([]ReviewSignal, 0, 4)
	if manifest, ok := readProjectManifest(dir); ok {
		signals = append(signals, manifestSignals(manifest)...)
	}
	signals = append(signals, npmrcSignals(dir)...)
	sort.Slice(signals, func(i, j int) bool { return signals[i].Message < signals[j].Message })
	return signals
}

// manifestSignals reports install hooks and git/tarball dependencies.
func manifestSignals(manifest projectManifest) []ReviewSignal {
	signals := make([]ReviewSignal, 0, 3)
	for _, hook := range installHooks {
		if _, ok := manifest.Scripts[hook]; ok {
			signals = append(signals, ReviewSignal{
				Level:   levelWarn,
				Message: `package.json defines a "` + hook + `" install hook`,
			})
		}
	}
	for _, dep := range manifestDependencies(manifest) {
		switch dependencyKind(dep.spec) {
		case "git":
			signals = append(signals, ReviewSignal{
				Level:   levelWarn,
				Message: `dependency "` + dep.name + `" is a git dependency`,
			})
		case "tarball":
			signals = append(signals, ReviewSignal{
				Level:   levelWarn,
				Message: `dependency "` + dep.name + `" is a tarball dependency`,
			})
		}
	}
	return signals
}

// dependencyKind classifies a version specification as a git or tarball
// dependency. The version string itself is never echoed: a git URL may carry a
// credential.
func dependencyKind(spec string) string {
	spec = strings.TrimSpace(spec)
	if spec == "" {
		return ""
	}
	lower := strings.ToLower(spec)
	for _, prefix := range []string{
		"git:", "git+", "github:", "gitlab:", "bitbucket:", "gist:",
		"ssh:", "git@",
	} {
		if strings.HasPrefix(lower, prefix) {
			return "git"
		}
	}
	if strings.HasPrefix(lower, "http:") || strings.HasPrefix(lower, "https:") {
		return "tarball"
	}
	if strings.HasPrefix(lower, "file:") {
		if strings.HasSuffix(lower, ".tgz") || strings.HasSuffix(lower, ".tar.gz") || strings.HasSuffix(lower, ".tar") {
			return "tarball"
		}
		return ""
	}
	// npm's GitHub shorthand: `user/repo`, optionally with a #ref.
	if !strings.HasPrefix(spec, "@") && !strings.Contains(spec, ":") {
		base := spec
		if i := strings.IndexAny(base, "#?"); i >= 0 {
			base = base[:i]
		}
		parts := strings.Split(base, "/")
		if len(parts) == 2 && parts[0] != "" && parts[1] != "" {
			return "git"
		}
	}
	return ""
}

// npmrcSignals reports a project .npmrc that points at another registry or
// re-enables install scripts. A line the parser does not understand is
// ignored: this pass is advisory.
func npmrcSignals(dir string) []ReviewSignal {
	data, ok := readCapped(filepath.Join(dir, ".npmrc"), maxNPMRCBytes)
	if !ok {
		return nil
	}

	signals := make([]ReviewSignal, 0, 2)
	seen := make(map[string]struct{}, 2)
	add := func(message string) {
		if _, duplicate := seen[message]; duplicate {
			return
		}
		seen[message] = struct{}{}
		signals = append(signals, ReviewSignal{Level: levelWarn, Message: message})
	}

	for _, line := range strings.Split(string(data), "\n") {
		line = strings.TrimSpace(line)
		if line == "" || strings.HasPrefix(line, "#") || strings.HasPrefix(line, ";") {
			continue
		}
		key, value, ok := strings.Cut(line, "=")
		if !ok {
			continue
		}
		key = strings.ToLower(strings.TrimSpace(key))
		value = strings.TrimSpace(value)
		switch {
		case key == "registry" || strings.HasSuffix(key, ":registry"):
			if !isDefaultNPMRegistry(value) {
				add("project .npmrc sets a custom registry")
			}
		case key == "ignore-scripts" && strings.EqualFold(value, "false"):
			add("project .npmrc re-enables install scripts (ignore-scripts=false)")
		}
	}
	return signals
}

// isDefaultNPMRegistry reports whether value points at npm's public registry.
// Any other value, including one this code cannot expand, is an override worth
// reporting.
func isDefaultNPMRegistry(value string) bool {
	value = strings.TrimSpace(strings.TrimSuffix(value, "/"))
	value = strings.TrimPrefix(value, "https://")
	value = strings.TrimPrefix(value, "http://")
	return strings.EqualFold(value, "registry.npmjs.org")
}
