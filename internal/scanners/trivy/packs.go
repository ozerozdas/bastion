package trivy

import (
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strings"
	"sync"

	"github.com/aquasecurity/trivy/pkg/iac/rego"
	"github.com/aquasecurity/trivy/pkg/iac/rego/schemas"
	"github.com/aquasecurity/trivy/pkg/iac/types"
	"github.com/open-policy-agent/opa/v1/ast"
)

const (
	// packsDirName is the user rule pack directory inside the data directory:
	// <DataDir>/rules/<pack-name>/*.rego (#205).
	packsDirName = "rules"

	// userNamespace is the Rego namespace user check packs live under. Trivy
	// only evaluates the namespaces named by --check-namespaces, so a pack's
	// package must be exactly user.<pack> to run.
	userNamespace = "user"

	// maxCheckFileBytes caps one Rego check file. It matches the Opengrep rule
	// limit: a real check is a few kilobytes.
	maxCheckFileBytes = 4 << 20
)

// packNameRE is the accepted pack directory name. A pack name becomes a
// finding's rule_pack, part of a warning and part of the Rego package, so it
// stays to safe characters.
var packNameRE = regexp.MustCompile(`^[a-z0-9][a-z0-9._-]*$`)

// schemaNameRE is the accepted name of a pack-local JSON schema. It must be a
// single path element: a schema reference comes from the check file and must
// never reach outside the pack directory.
var schemaNameRE = regexp.MustCompile(`^[a-zA-Z0-9][a-zA-Z0-9._-]*$`)

// allowedNondeterministicBuiltins are the nondeterministic builtins a check may
// still call. time.now_ns only reads the clock, so it cannot reach the network
// or the process environment; every other nondeterministic builtin can.
var allowedNondeterministicBuiltins = map[string]bool{
	"time.now_ns": true,
}

// checkPack is one validated user Rego pack. namespace is the package prefix
// its checks must declare; ids holds every check id it contributes, so a
// result can be attributed to it and a later pack can be checked against it.
type checkPack struct {
	name      string
	dir       string
	namespace string
	ids       []string
}

// discoverCheckPacks finds and validates the user Rego packs below
// <DataDir>/rules. Each subdirectory is one pack, and its name is the pack
// name. A directory without .rego files is not a Trivy pack and is left to the
// other scanners. An invalid pack is skipped with a warning that names it and
// the offending file; the other packs and Trivy's built-in checks still run.
//
// Check ids are the findings' identity, so an id that also belongs to Trivy's
// built-in checks, or to a pack loaded earlier, skips the whole pack with a
// warning: running both would leave two findings for one rule that cannot be
// told apart. Packs load in name order, so which pack keeps a shared id never
// depends on readdir order.
func discoverCheckPacks(dataDir string) ([]checkPack, []string) {
	if dataDir == "" {
		return nil, nil
	}
	root := filepath.Join(dataDir, packsDirName)
	entries, err := os.ReadDir(root)
	if errors.Is(err, os.ErrNotExist) {
		return nil, nil
	}
	if err != nil {
		return nil, []string{fmt.Sprintf("trivy: read rule packs directory: %v", err)}
	}

	var candidates []struct {
		name string
		dir  string
	}
	var warnings []string
	for _, entry := range entries {
		if !entry.IsDir() {
			// os.ReadDir does not follow a symlinked directory, so it would
			// otherwise vanish without a trace.
			if entry.Type()&os.ModeSymlink != 0 {
				warnings = append(warnings,
					fmt.Sprintf("trivy: skipping rule pack %q: it is a symlink, which is not followed", entry.Name()))
			}
			continue
		}
		name := entry.Name()
		if !packNameRE.MatchString(name) {
			warnings = append(warnings,
				fmt.Sprintf("trivy: skipping rule pack %q: the name must match %s", name, packNameRE))
			continue
		}
		dir, err := filepath.Abs(filepath.Join(root, name))
		if err != nil {
			warnings = append(warnings,
				fmt.Sprintf("trivy: skipping rule pack %q: %v", name, err))
			continue
		}
		candidates = append(candidates, struct {
			name string
			dir  string
		}{name: name, dir: dir})
	}
	if len(candidates) == 0 {
		return nil, warnings
	}
	sort.Slice(candidates, func(i, j int) bool { return candidates[i].name < candidates[j].name })

	// The built-in ids are the first claim on an id. Loading them parses
	// Trivy's embedded policies, so it only happens once a pack exists.
	claimed := make(map[string]string)
	for id := range builtinCheckIDs() {
		claimed[id] = "Trivy's built-in checks"
	}

	var packs []checkPack
	for _, candidate := range candidates {
		pack, errs := loadCheckPack(candidate.name, candidate.dir, claimed)
		if len(errs) > 0 {
			warnings = append(warnings,
				fmt.Sprintf("trivy: skipping rule pack %q: %s", candidate.name, strings.Join(errs, "; ")))
			continue
		}
		if len(pack.ids) == 0 {
			// No .rego file: the directory belongs to another scanner.
			continue
		}
		for _, id := range pack.ids {
			claimed[claimKey(id)] = fmt.Sprintf("pack %q", pack.name)
		}
		packs = append(packs, pack)
	}
	return packs, warnings
}

// loadCheckPack validates every Rego file at the top of one pack directory. A
// pack is all-or-nothing: one unreadable or invalid file skips the whole pack,
// so a partially loaded pack can never be mistaken for a complete one. claimed
// maps a check id already taken by Trivy's built-in checks or an earlier pack
// to its owner; such an id is a pack error, because Trivy would run both.
// An empty pack with no files is not an error: the directory is not a Trivy
// pack at all.
func loadCheckPack(name, dir string, claimed map[string]string) (checkPack, []string) {
	entries, err := os.ReadDir(dir)
	if err != nil {
		return checkPack{}, []string{err.Error()}
	}

	var files []string
	var subdirs []string
	for _, entry := range entries {
		if entry.IsDir() {
			subdirs = append(subdirs, entry.Name())
			continue
		}
		if isCheckFile(entry.Name()) {
			files = append(files, entry.Name())
		}
	}
	if len(files) == 0 {
		return checkPack{}, nil
	}

	var problems []string
	for _, subdir := range subdirs {
		// Trivy loads a config directory recursively, and bastion has only
		// validated the files at the top.
		problems = append(problems,
			fmt.Sprintf("%s: subdirectories are not allowed in a rule pack", subdir))
	}
	if len(problems) > 0 {
		return checkPack{}, problems
	}
	sort.Strings(files)

	pack := checkPack{
		name:      name,
		dir:       dir,
		namespace: userNamespace + "." + name,
	}
	seen := make(map[string]string, len(files))
	for _, file := range files {
		path := filepath.Join(dir, file)
		// Lstat does not follow a symlink: a linked check file could point at
		// content outside the pack that was never validated.
		info, err := os.Lstat(path)
		if err != nil {
			problems = append(problems, fmt.Sprintf("%s: %v", file, err))
			continue
		}
		if !info.Mode().IsRegular() {
			problems = append(problems, fmt.Sprintf("%s: not a regular file", file))
			continue
		}
		if info.Size() > maxCheckFileBytes {
			problems = append(problems,
				fmt.Sprintf("%s: %d bytes, limit is %d", file, info.Size(), maxCheckFileBytes))
			continue
		}
		data, err := os.ReadFile(path) //nolint:gosec // path is below the user's data directory.
		if err != nil {
			problems = append(problems, fmt.Sprintf("%s: %v", file, err))
			continue
		}
		ids, err := validateCheckFile(pack.namespace, dir, data)
		if err != nil {
			problems = append(problems, fmt.Sprintf("%s: %v", file, err))
			continue
		}
		for _, id := range ids {
			key := claimKey(id)
			if other, ok := seen[key]; ok {
				problems = append(problems,
					fmt.Sprintf("%s: check %q is already declared in %s", file, id, other))
				continue
			}
			seen[key] = file
			if owner, ok := claimed[key]; ok {
				problems = append(problems,
					fmt.Sprintf("%s: check %q is already provided by %s", file, id, owner))
				continue
			}
			pack.ids = append(pack.ids, id)
		}
	}
	if len(problems) > 0 {
		return checkPack{}, problems
	}
	return pack, nil
}

// isCheckFile reports whether a pack directory entry is a Rego check file. It
// mirrors Trivy's own loader exactly: the ".rego" suffix is case-sensitive,
// "_test.rego" files are test data Trivy skips, and dotfiles are ignored. A
// file Trivy ignores must not be validated either: doing so would warn about
// checks that never run and would let a dotfile reserve an id.
func isCheckFile(name string) bool {
	if !strings.HasSuffix(name, ".rego") || strings.HasSuffix(name, "_test.rego") {
		return false
	}
	return !strings.HasPrefix(name, ".")
}

// validateCheckFile parses one Rego file and returns the check id its METADATA
// declares. The package must be exactly the pack's namespace, so two packs
// cannot claim one another's files, a sub-package cannot add rules Trivy
// attributes to another namespace, and Trivy's --check-namespaces user actually
// selects it.
//
// The file is also checked for anything that would abort the whole scan or let
// a check escape it: a schema reference Trivy cannot resolve, and a builtin
// that reaches the network or the process environment.
func validateCheckFile(namespace, dir string, data []byte) ([]string, error) {
	module, err := rego.ParseRegoModule("check.rego", string(data))
	if err != nil {
		return nil, fmt.Errorf("invalid Rego: %w", err)
	}
	if module.Package == nil {
		return nil, errors.New("has no package")
	}
	// OPA's package ref string carries the data root; Trivy's own loader
	// strips it before comparing namespaces.
	pkg := strings.TrimPrefix(module.Package.Path.String(), "data.")
	if pkg != namespace {
		return nil, fmt.Errorf("package %q must be exactly %s", pkg, namespace)
	}
	if err := validateSchemas(module, dir); err != nil {
		return nil, err
	}
	if err := validateBuiltins(module); err != nil {
		return nil, err
	}
	metadata, err := rego.MetadataFromAnnotations(module)
	if err != nil {
		return nil, fmt.Errorf("read METADATA: %w", err)
	}
	id := ""
	if metadata != nil {
		id = strings.TrimSpace(metadata.ID)
	}
	if id == "" {
		return nil, errors.New("has no METADATA with a custom id")
	}
	// Trivy defaults a missing custom.id to "N/A". Such a check would store
	// "N/A" as a finding's rule id, which no user can act on or look up.
	if strings.EqualFold(id, "N/A") {
		return nil, errors.New(`has no METADATA with a custom id ("N/A")`)
	}
	return []string{id}, nil
}

// validateSchemas rejects a check whose METADATA references a schema Trivy
// cannot resolve. Trivy builds one schema set for the whole scan and aborts on
// an unknown name ("could not find schema"), so one bad reference would fail
// every check, not just this one.
//
// A name is accepted when Trivy ships it (schemas.SchemaMap), when it is the
// backwards-compatible "input" alias, or when "<name>.json" sits in the pack
// directory, which is where Trivy's loader looks because the pack directory is
// its config-check path.
func validateSchemas(module *ast.Module, dir string) error {
	for _, annotation := range module.Annotations {
		for _, annotationSchema := range annotation.Schemas {
			name, err := annotationSchema.Schema.Ptr()
			if err != nil || name == "" || name == "input" {
				// Trivy ignores a non-string or missing name; there is
				// nothing to resolve.
				continue
			}
			if isBuiltinSchema(name) {
				continue
			}
			if !schemaNameRE.MatchString(name) {
				return fmt.Errorf("references schema %q: the name must be a plain file name", name)
			}
			path := filepath.Join(dir, name+".json")
			info, err := os.Lstat(path) //nolint:gosec // name is one path element (schemaNameRE) inside the user's pack directory.
			if err != nil || !info.Mode().IsRegular() {
				return fmt.Errorf("references schema %q, which is neither a Trivy built-in schema nor a regular %s.json in the pack", name, name)
			}
			// Trivy parses the schema and aborts the scan on malformed JSON.
			data, err := os.ReadFile(path) //nolint:gosec // name is one path element (schemaNameRE) inside the user's pack directory.
			if err != nil {
				return fmt.Errorf("read schema %q: %w", name, err)
			}
			if !json.Valid(data) {
				return fmt.Errorf("schema %q (%s.json) is not valid JSON", name, name)
			}
		}
	}
	return nil
}

// isBuiltinSchema reports whether name is one of the schemas Trivy embeds.
func isBuiltinSchema(name string) bool {
	_, ok := schemas.SchemaMap[types.Source(name)]
	return ok
}

// validateBuiltins rejects a check that calls a nondeterministic builtin.
// Packs run with OPA's full capabilities: http.send makes network requests and
// opa.runtime() returns the whole process environment, so a rule pack would
// otherwise be able to read secrets or call out during a scan. Every builtin
// OPA marks nondeterministic can reach process state, except time.now_ns,
// which only reads the clock.
func validateBuiltins(module *ast.Module) error {
	var forbidden string
	check := func(operator *ast.Term) {
		if forbidden != "" || operator == nil {
			return
		}
		name := operator.String()
		builtin, ok := ast.BuiltinMap[name]
		if ok && builtin.Nondeterministic && !allowedNondeterministicBuiltins[name] {
			forbidden = name
		}
	}
	// A call is either a whole expression (`http.send(x)`) or a term nested
	// in one (`res := http.send(x)`); look at both.
	ast.WalkExprs(module, func(expr *ast.Expr) bool {
		if expr.IsCall() {
			check(ast.NewTerm(expr.Operator()))
		}
		return forbidden != ""
	})
	ast.WalkTerms(module, func(term *ast.Term) bool {
		if call, ok := term.Value.(ast.Call); ok && len(call) > 0 {
			check(call[0])
		}
		return forbidden != ""
	})
	if forbidden == "" {
		return nil
	}
	return fmt.Errorf("calls built-in %q, which rule packs may not use: it can read the network or process environment", forbidden)
}

// builtinCheckIDs collects every check id Trivy's embedded policies declare:
// the id, the AVD id and the aliases that can appear in another report. Loading
// and parsing the embedded set is not free, so it happens once per process.
var builtinCheckIDs = sync.OnceValue(func() map[string]bool {
	ids := make(map[string]bool)
	modules, err := rego.LoadEmbeddedPolicies()
	if err != nil {
		// Without the embedded set there is nothing to collide with; a scan
		// still works, it just cannot protect against a shadowing id.
		return ids
	}
	for _, module := range modules {
		metadata, err := rego.MetadataFromAnnotations(module)
		if err != nil || metadata == nil {
			continue
		}
		//nolint:staticcheck // AVD ids are deprecated in the metadata but still identify embedded checks.
		for _, id := range append([]string{metadata.ID, metadata.AVDID}, metadata.Aliases...) {
			if key := claimKey(id); key != "" {
				ids[key] = true
			}
		}
	}
	return ids
})

// claimKey normalizes a check id for collision detection. Trivy matches ids
// case-sensitively, but reporting two ids that differ only in case would still
// hide one rule behind the other, so claims compare case-insensitively.
func claimKey(id string) string {
	return strings.ToUpper(strings.TrimSpace(id))
}

// packNamespaces maps each pack's Rego namespace to its name. It is attached
// to a RawResult so Normalize can attribute a misconfiguration to its pack.
func packNamespaces(packs []checkPack) map[string]string {
	if len(packs) == 0 {
		return nil
	}
	namespaces := make(map[string]string, len(packs))
	for _, pack := range packs {
		namespaces[pack.namespace] = pack.name
	}
	return namespaces
}

// packForNamespace attributes a result namespace to a pack by longest
// namespace prefix. Packs must declare exactly their namespace, but a longer
// pack name ("team.alpha") must still win over a shorter one ("team"), and a
// built-in namespace matches nothing.
func packForNamespace(namespaces map[string]string, namespace string) string {
	namespace = strings.TrimSpace(namespace)
	if namespace == "" {
		return ""
	}
	best, name := "", ""
	for prefix, candidate := range namespaces {
		if namespace != prefix && !strings.HasPrefix(namespace, prefix+".") {
			continue
		}
		if len(prefix) > len(best) {
			best, name = prefix, candidate
		}
	}
	return name
}
