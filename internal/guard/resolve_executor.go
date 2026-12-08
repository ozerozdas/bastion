package guard

import "strings"

// ResolveExecutor turns an npx or bunx command line into the one package it
// would fetch and run. It shares resolveCommand with the MCP inventory, so the
// package the guard checks is the one the inventory resolves for the same
// server; the pin is kept only when the argument names an exact version.
//
// Anything the executor parser does not understand — an unknown option, no
// package, several packages, a git URL or a local path — is incomplete: the
// guard does not guess which package would run.
func ResolveExecutor(pm string, args []string) Resolution {
	spec, reason := resolveCommand(pm, args)
	if reason != "" {
		return Resolution{Command: pm, Unresolved: []string{reason}, Incomplete: true}
	}
	spec, reason = executorSpec(spec)
	if reason != "" {
		return Resolution{
			Command:    pm,
			Unresolved: []string{reason + ": " + pm},
			Incomplete: true,
		}
	}
	return Resolution{Command: pm, Specs: []PkgSpec{spec}, Source: "arguments"}
}

// executorSpec validates the spec resolveCommand reported. A non-registry
// package (a git URL, a path, a bare binary name the inventory could not
// resolve either) cannot be checked, so it makes the resolution incomplete.
func executorSpec(spec PkgSpec) (PkgSpec, string) {
	if spec.Ecosystem != EcosystemNPM {
		return PkgSpec{}, "a package that is not on the npm registry"
	}
	name, reason := executorName(spec.Name)
	if reason != "" {
		return PkgSpec{}, reason
	}
	return PkgSpec{Ecosystem: EcosystemNPM, Name: name, Version: exactNPMVersion(spec.Version)}, ""
}

// executorPkgSpec maps a raw `name@version` spec onto an exact npm package,
// rejecting anything that is not a registry package.
func executorPkgSpec(named string) (PkgSpec, string) {
	named = strings.TrimSpace(named)
	if reason := nonRegistrySpec(named); reason != "" {
		return PkgSpec{}, reason
	}
	name, version := splitNpmSpec(named)
	name, reason := executorName(name)
	if reason != "" {
		return PkgSpec{}, reason
	}
	return PkgSpec{Ecosystem: EcosystemNPM, Name: name, Version: exactNPMVersion(version)}, ""
}

// executorName normalizes and validates a registry package name.
func executorName(name string) (string, string) {
	name = strings.ToLower(strings.TrimSpace(name))
	if name == "" {
		return "", "an empty package name"
	}
	if reason := nonRegistrySpec(name); reason != "" {
		return "", reason
	}
	if reason := invalidNPMName(name); reason != "" {
		return "", reason
	}
	return name, ""
}
