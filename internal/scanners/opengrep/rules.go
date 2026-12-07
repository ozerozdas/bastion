package opengrep

import (
	"archive/tar"
	"compress/gzip"
	"errors"
	"fmt"
	"io"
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

	var packs []rulePack
	var warnings []string
	for _, entry := range entries {
		if !entry.IsDir() {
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
		pack, errs := loadRulePack(name, dir)
		if len(errs) > 0 {
			warnings = append(warnings,
				fmt.Sprintf("opengrep: skipping rule pack %q: %s", name, strings.Join(errs, "; ")))
			continue
		}
		packs = append(packs, pack)
	}
	sort.Slice(packs, func(i, j int) bool { return packs[i].name < packs[j].name })
	return packs, warnings
}

// loadRulePack validates every rule file at the top of one pack directory. A
// pack is all-or-nothing: one unreadable or invalid file skips the whole pack,
// so a partially loaded pack can never be mistaken for a complete one.
func loadRulePack(name, dir string) (rulePack, []string) {
	entries, err := os.ReadDir(dir)
	if err != nil {
		return rulePack{}, []string{err.Error()}
	}

	var files []string
	for _, entry := range entries {
		if entry.IsDir() || !isPackRuleFile(entry.Name()) {
			continue
		}
		files = append(files, entry.Name())
	}
	if len(files) == 0 {
		return rulePack{}, []string{"no .yaml or .yml rule files"}
	}
	sort.Strings(files)

	pack := rulePack{name: name, dir: dir}
	seen := make(map[string]string, len(files))
	var problems []string
	for _, file := range files {
		path := filepath.Join(dir, file)
		info, err := os.Stat(path)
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
		}
		pack.ids = append(pack.ids, ids...)
	}
	if len(problems) > 0 {
		return rulePack{}, problems
	}
	return pack, nil
}

// isPackRuleFile reports whether a pack directory entry is a rule file.
func isPackRuleFile(name string) bool {
	ext := strings.ToLower(filepath.Ext(name))
	return ext == ".yaml" || ext == ".yml"
}

// validateRuleFile parses one rule file and returns its rule ids. It accepts
// both the `rules:` list form and a single rule document, and enforces the
// keys opengrep needs to compile a rule: id, message, severity, languages and
// a pattern key.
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
		if languages, ok := rule["languages"].([]any); !ok || len(languages) == 0 {
			return nil, fmt.Errorf("rule %q has no languages", id)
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

// hasPatternKey reports whether a rule has the matching pattern opengrep
// requires. pattern-either and pattern-regex are accepted alongside pattern
// and patterns.
func hasPatternKey(rule map[string]any) bool {
	for key := range rule {
		if strings.HasPrefix(key, "pattern") {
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
