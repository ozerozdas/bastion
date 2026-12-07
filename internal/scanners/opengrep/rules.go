package opengrep

import (
	"archive/tar"
	"compress/gzip"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path"
	"path/filepath"
	"regexp"
	"sort"
	"strings"

	"gopkg.in/yaml.v3"
)

// rulesTopDir is the single top-level directory in the pinned tarball.
const rulesTopDir = "opengrep-rules-" + rulesCommit

// packsDirName is the user rule pack directory inside the data directory:
// <DataDir>/rules/<pack-name>/*.yaml|yml (#205).
const packsDirName = "rules"

// packNameRE is the accepted pack directory name. A pack name becomes a
// finding's rule_pack and part of a warning, so it stays to safe characters.
var packNameRE = regexp.MustCompile(`^[a-z0-9][a-z0-9._-]*$`)

// rulePack is one validated user pack. ids holds every rule id the pack
// declares, so a result can be attributed to it even when opengrep prefixes
// the check id with the config path.
type rulePack struct {
	name string
	dir  string
	ids  []string
}

// skipRuleDir names directories that hold no rules bastion should load:
// upstream tests and fixtures, and the stats scripts' YAML data.
var skipRuleDir = map[string]bool{
	"test":     true,
	"tests":    true,
	"testdata": true,
	"fixture":  true,
	"fixtures": true,
	"stats":    true,
}

// extractRules unpacks the rule files of a pinned rules tarball into dst.
//
// The archive is untrusted: absolute paths, parent segments, symlinks and hard
// links are rejected; every entry must sit below the pinned top directory; and
// only .yaml/.yml files are written, so a crafted archive cannot write outside
// dst or install arbitrary content. Dot-directories (such as .github) and
// upstream test, fixture and stats directories are skipped because their YAML
// is not a rule set.
func extractRules(archivePath, dst string) error {
	file, err := os.Open(archivePath) //nolint:gosec // path comes from the module download.
	if err != nil {
		return err
	}
	defer func() { _ = file.Close() }()

	gz, err := gzip.NewReader(file)
	if err != nil {
		return fmt.Errorf("read archive: %w", err)
	}
	defer func() { _ = gz.Close() }()

	reader := tar.NewReader(gz)
	var total int64
	files := 0
	for {
		header, err := reader.Next()
		if errors.Is(err, io.EOF) {
			break
		}
		if err != nil {
			return fmt.Errorf("read archive: %w", err)
		}

		// PAX metadata headers (the codeload archive carries a
		// pax_global_header) are not files and are skipped before any path
		// check.
		if header.Typeflag == tar.TypeXHeader || header.Typeflag == tar.TypeXGlobalHeader {
			continue
		}

		name := path.Clean(strings.ReplaceAll(header.Name, `\`, "/"))
		if name == "." {
			continue
		}
		if path.IsAbs(name) || name == ".." || strings.HasPrefix(name, "../") {
			return fmt.Errorf("archive contains an unsafe path %q", header.Name)
		}
		if name != rulesTopDir && !strings.HasPrefix(name, rulesTopDir+"/") {
			return fmt.Errorf("archive entry %q is outside %s", header.Name, rulesTopDir)
		}
		rel := strings.TrimPrefix(name, rulesTopDir)
		rel = strings.TrimPrefix(rel, "/")
		if rel == "" {
			continue
		}

		switch header.Typeflag {
		case tar.TypeDir:
			continue
		case tar.TypeReg:
			// Continue below.
		case tar.TypeSymlink, tar.TypeLink:
			return fmt.Errorf("archive entry %q is a link, which is not allowed", header.Name)
		default:
			return fmt.Errorf("archive entry %q has unsupported type %q", header.Name, header.Typeflag)
		}

		if !isRuleFile(rel) {
			continue
		}
		if header.Size < 0 || header.Size > maxRuleFileBytes {
			return fmt.Errorf("rule %q is %d bytes, limit is %d", header.Name, header.Size, maxRuleFileBytes)
		}
		total += header.Size
		if total > maxRulesTotalBytes {
			return fmt.Errorf("rule set exceeds the %d byte limit", maxRulesTotalBytes)
		}
		if !filepath.IsLocal(filepath.FromSlash(rel)) {
			return fmt.Errorf("archive entry %q is not a local path", header.Name)
		}

		target := filepath.Join(dst, filepath.FromSlash(rel))
		if err := os.MkdirAll(filepath.Dir(target), 0o700); err != nil {
			return fmt.Errorf("create rule directory: %w", err)
		}
		out, err := os.OpenFile(target, os.O_CREATE|os.O_WRONLY|os.O_TRUNC, 0o600) //nolint:gosec // target is below dst.
		if err != nil {
			return fmt.Errorf("create rule file: %w", err)
		}
		written, copyErr := io.Copy(out, io.LimitReader(reader, header.Size))
		closeErr := out.Close()
		switch {
		case copyErr != nil:
			return fmt.Errorf("write rule file: %w", copyErr)
		case written != header.Size:
			return fmt.Errorf("rule file %q is truncated", header.Name)
		case closeErr != nil:
			return fmt.Errorf("close rule file: %w", closeErr)
		}
		files++
	}
	if files == 0 {
		return errors.New("archive contains no rule files")
	}
	return nil
}

// isRuleFile reports whether a relative archive path is a rule file bastion
// should extract: a .yaml/.yml file outside dot-directories, test/fixture
// directories and the stats directory.
func isRuleFile(rel string) bool {
	ext := strings.ToLower(path.Ext(rel))
	if ext != ".yaml" && ext != ".yml" {
		return false
	}
	segments := strings.Split(rel, "/")
	for i, segment := range segments {
		if strings.HasPrefix(segment, ".") {
			return false
		}
		// stats sits at the archive root.
		if i == 0 && skipRuleDir[segment] {
			return false
		}
		if i < len(segments)-1 && skipRuleDir[segment] {
			return false
		}
	}
	return true
}

// rulePacks discovers and validates the user packs below <DataDir>/rules.
// Each subdirectory is one pack, and its name is the pack name. An invalid
// pack is skipped with a warning that names it and the offending file; the
// other packs and the bundled rules still run.
//
// A rule id is a finding's identity, so an id that also belongs to the bundled
// rules, or to a pack loaded earlier, is skipped with a warning: running both
// would leave two findings for one rule that cannot be told apart. Packs load
// in name order, so which pack keeps a shared id never depends on readdir
// order.
func (s *Service) rulePacks() ([]rulePack, []string) {
	if s == nil || s.dataDir == "" {
		return nil, nil
	}
	root := filepath.Join(s.dataDir, packsDirName)
	entries, err := os.ReadDir(root)
	if errors.Is(err, os.ErrNotExist) {
		return nil, nil
	}
	if err != nil {
		return nil, []string{fmt.Sprintf("opengrep: read rule packs directory: %v", err)}
	}

	// The bundled ids are the first claim on an id. Without a module
	// directory there is no bundled set to collide with.
	claimed := make(map[string]string)
	if s.modulesDir != "" {
		for id := range bundledRuleIDs(s.RulesDir()) {
			claimed[id] = "the bundled rules"
		}
	}

	var packs []rulePack
	var warnings []string
	for _, entry := range entries {
		if !entry.IsDir() {
			// os.ReadDir does not follow a symlinked directory, so it would
			// otherwise vanish without a trace.
			if entry.Type()&os.ModeSymlink != 0 {
				warnings = append(warnings,
					fmt.Sprintf("opengrep: skipping rule pack %q: it is a symlink, which is not followed", entry.Name()))
			}
			continue
		}
		name := entry.Name()
		if !packNameRE.MatchString(name) {
			warnings = append(warnings,
				fmt.Sprintf("opengrep: skipping rule pack %q: the name must match %s", name, packNameRE))
			continue
		}
		dir, err := filepath.Abs(filepath.Join(root, name))
		if err != nil {
			warnings = append(warnings,
				fmt.Sprintf("opengrep: skipping rule pack %q: %v", name, err))
			continue
		}
		pack, errs, collisions := loadRulePack(name, dir, claimed)
		warnings = append(warnings, collisions...)
		if len(errs) > 0 {
			warnings = append(warnings,
				fmt.Sprintf("opengrep: skipping rule pack %q: %s", name, strings.Join(errs, "; ")))
			continue
		}
		if len(pack.ids) == 0 {
			// A directory with only .rego files belongs to Trivy.
			continue
		}
		for _, id := range pack.ids {
			claimed[id] = fmt.Sprintf("pack %q", pack.name)
		}
		packs = append(packs, pack)
	}
	sort.Slice(packs, func(i, j int) bool { return packs[i].name < packs[j].name })
	return packs, warnings
}

// bundledRuleIDs collects every rule id the extracted bundled rule set
// declares. A file that cannot be read or validated is ignored: the bundled
// set's integrity is Install's job, and it must not stop user packs from
// loading.
func bundledRuleIDs(dir string) map[string]bool {
	ids := make(map[string]bool)
	if dir == "" {
		return ids
	}
	_ = filepath.WalkDir(dir, func(path string, entry fs.DirEntry, err error) error {
		if err != nil || entry.IsDir() || entry.Type()&os.ModeSymlink != 0 {
			return nil
		}
		if !isPackRuleFile(entry.Name()) {
			return nil
		}
		data, err := os.ReadFile(path) //nolint:gosec // path is below the module directory.
		if err != nil {
			return nil
		}
		found, err := validateRuleFile(data)
		if err != nil {
			return nil
		}
		for _, id := range found {
			ids[id] = true
		}
		return nil
	})
	return ids
}

// loadRulePack validates every rule file at the top of one pack directory. A
// pack is all-or-nothing: one unreadable or invalid file skips the whole pack,
// so a partially loaded pack can never be mistaken for a complete one. claimed
// maps a rule id already taken by the bundled rules or an earlier pack to its
// owner; such rules are dropped with a warning. Only a valid pack returns ids,
// so a skipped pack never claims an id.
//
// A directory with .rego files but no rule file is a Trivy check pack sharing
// <DataDir>/rules, not an Opengrep pack: it returns an empty pack without an
// error and rulePacks leaves it out.
func loadRulePack(name, dir string, claimed map[string]string) (rulePack, []string, []string) {
	entries, err := os.ReadDir(dir)
	if err != nil {
		return rulePack{}, []string{err.Error()}, nil
	}

	var files []string
	var problems []string
	hasRego := false
	for _, entry := range entries {
		if entry.IsDir() {
			// opengrep loads a config directory recursively, and bastion has
			// only validated the files at the top.
			problems = append(problems,
				fmt.Sprintf("%s: subdirectories are not allowed in a rule pack", entry.Name()))
			continue
		}
		if strings.EqualFold(filepath.Ext(entry.Name()), ".rego") {
			hasRego = true
			continue
		}
		if !isPackRuleFile(entry.Name()) {
			continue
		}
		files = append(files, entry.Name())
	}
	if len(problems) > 0 {
		return rulePack{}, problems, nil
	}
	if len(files) == 0 {
		if hasRego {
			// A Trivy Rego pack, not an Opengrep one: leave it to Trivy and
			// say nothing. Only a directory with neither kind is a mistake.
			return rulePack{}, nil, nil
		}
		return rulePack{}, []string{"no .yaml or .yml rule files"}, nil
	}
	sort.Strings(files)

	pack := rulePack{name: name, dir: dir}
	seen := make(map[string]string, len(files))
	var warnings []string
	for _, file := range files {
		path := filepath.Join(dir, file)
		// Lstat does not follow a symlink: a linked rule file could point at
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
		if info.Size() > maxRuleFileBytes {
			problems = append(problems,
				fmt.Sprintf("%s: %d bytes, limit is %d", file, info.Size(), maxRuleFileBytes))
			continue
		}
		data, err := os.ReadFile(path) //nolint:gosec // path is below the user's data directory.
		if err != nil {
			problems = append(problems, fmt.Sprintf("%s: %v", file, err))
			continue
		}
		ids, err := validateRuleFile(data)
		if err != nil {
			problems = append(problems, fmt.Sprintf("%s: %v", file, err))
			continue
		}
		for _, id := range ids {
			if other, ok := seen[id]; ok {
				problems = append(problems,
					fmt.Sprintf("%s: rule %q is already declared in %s", file, id, other))
				continue
			}
			seen[id] = file
			if owner, ok := claimed[id]; ok {
				warnings = append(warnings, fmt.Sprintf(
					"opengrep: rule pack %q: skipping rule %q in %s: the id is already provided by %s",
					name, id, file, owner))
				continue
			}
			pack.ids = append(pack.ids, id)
		}
	}
	if len(problems) > 0 {
		return rulePack{}, problems, nil
	}
	if len(pack.ids) == 0 {
		return rulePack{}, []string{"every rule id is already provided by the bundled rules or an earlier pack"}, warnings
	}
	return pack, nil, warnings
}

// isPackRuleFile reports whether a pack directory entry is a rule file.
func isPackRuleFile(name string) bool {
	ext := strings.ToLower(filepath.Ext(name))
	return ext == ".yaml" || ext == ".yml"
}

// validateRuleFile parses one rule file and returns its rule ids. It accepts
// both the `rules:` list form and a single rule document, and enforces the
// keys opengrep needs to compile a rule: id, message, severity, a target
// selector (languages or files) and a pattern key.
func validateRuleFile(data []byte) ([]string, error) {
	var document any
	if err := yaml.Unmarshal(data, &document); err != nil {
		return nil, fmt.Errorf("invalid YAML: %w", err)
	}
	rules, err := documentRules(document)
	if err != nil {
		return nil, err
	}
	if len(rules) == 0 {
		return nil, errors.New("contains no rules")
	}

	ids := make([]string, 0, len(rules))
	for index, raw := range rules {
		rule, ok := raw.(map[string]any)
		if !ok {
			return nil, fmt.Errorf("rule %d is not a mapping", index+1)
		}
		id := strings.TrimSpace(stringValue(rule["id"]))
		if id == "" {
			return nil, fmt.Errorf("rule %d has no id", index+1)
		}
		if strings.TrimSpace(stringValue(rule["message"])) == "" {
			return nil, fmt.Errorf("rule %q has no message", id)
		}
		if strings.TrimSpace(stringValue(rule["severity"])) == "" {
			return nil, fmt.Errorf("rule %q has no severity", id)
		}
		if !hasLanguages(rule) {
			return nil, fmt.Errorf("rule %q has no languages or files", id)
		}
		if !hasPatternKey(rule) {
			return nil, fmt.Errorf("rule %q has no pattern key", id)
		}
		ids = append(ids, id)
	}
	return ids, nil
}

// documentRules extracts the rule list from a YAML document. A file is either
// a list, a mapping with a `rules:` list, or one rule mapping.
func documentRules(document any) ([]any, error) {
	switch doc := document.(type) {
	case []any:
		return doc, nil
	case map[string]any:
		raw, ok := doc["rules"]
		if !ok {
			return []any{doc}, nil
		}
		rules, ok := raw.([]any)
		if !ok {
			return nil, errors.New(`"rules" is not a list`)
		}
		return rules, nil
	default:
		return nil, errors.New("is not a rule document")
	}
}

// rulePatternKeys are the rule keys that give opengrep something to match. A
// rule without one of them does not compile; a key that merely starts with
// "pattern" (such as the pattern-not-* exclusions) cannot stand alone.
var rulePatternKeys = []string{
	"pattern",
	"patterns",
	"pattern-either",
	"pattern-regex",
	// Taint mode matches with a source/sink pair rather than one pattern.
	"pattern-sources",
	"pattern-sinks",
}

// hasPatternKey reports whether a rule has the matching pattern opengrep
// requires.
func hasPatternKey(rule map[string]any) bool {
	for _, key := range rulePatternKeys {
		if _, ok := rule[key]; ok {
			return true
		}
	}
	return false
}

// hasLanguages reports whether a rule selects its targets. opengrep accepts
// `languages` or, as an alternative, a `files` glob list.
func hasLanguages(rule map[string]any) bool {
	for _, key := range []string{"languages", "files"} {
		if list, ok := rule[key].([]any); ok && len(list) > 0 {
			return true
		}
	}
	return false
}

// stringValue renders a YAML scalar. Non-scalar values become empty.
func stringValue(value any) string {
	switch v := value.(type) {
	case string:
		return v
	case fmt.Stringer:
		return v.String()
	default:
		return ""
	}
}
