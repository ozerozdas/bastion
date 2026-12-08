package trivy

import (
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"
)

// writeRegoCheck writes one valid Rego check declaring id under pkg.
func writeRegoCheck(t *testing.T, dir, pkg, id string) {
	t.Helper()
	body := fmt.Sprintf(`# METADATA
# title: "Test check"
# description: "A check used by the pack tests."
# scope: package
# custom:
#   id: %s
#   severity: LOW
#   provider: generic
#   service: general

package %s

deny[res] {
	res := "test"
}
`, id, pkg)
	if err := os.MkdirAll(dir, 0o750); err != nil {
		t.Fatalf("create pack dir: %v", err)
	}
	if err := os.WriteFile(filepath.Join(dir, "check.rego"), []byte(body), 0o600); err != nil {
		t.Fatalf("write check file: %v", err)
	}
}

// writePackFile writes one file into a pack directory, creating it if needed.
func writePackFile(t *testing.T, dir, name string, body []byte) {
	t.Helper()
	if err := os.MkdirAll(dir, 0o750); err != nil {
		t.Fatalf("create pack dir: %v", err)
	}
	if err := os.WriteFile(filepath.Join(dir, name), body, 0o600); err != nil {
		t.Fatalf("write %s: %v", name, err)
	}
}

// requireWarning fails unless one warning contains every part.
func requireWarning(t *testing.T, warnings []string, parts ...string) {
	t.Helper()
	for _, warning := range warnings {
		matched := true
		for _, part := range parts {
			if !strings.Contains(warning, part) {
				matched = false
				break
			}
		}
		if matched {
			return
		}
	}
	t.Fatalf("no warning contains %q in %q", parts, warnings)
}

func TestPackBuiltinCheckIDsLoad(t *testing.T) {
	start := time.Now()
	ids := builtinCheckIDs()
	t.Logf("builtinCheckIDs: %d ids in %s", len(ids), time.Since(start))

	if len(ids) == 0 {
		t.Fatal("builtinCheckIDs is empty: the embedded policies did not load")
	}
	for _, id := range []string{"DS-0004", "AVD-DS-0004"} {
		if !ids[claimKey(id)] {
			t.Errorf("builtinCheckIDs misses %q", id)
		}
	}
}

func TestDiscoverCheckPacksValid(t *testing.T) {
	dataDir := t.TempDir()
	writeRegoCheck(t, filepath.Join(dataDir, packsDirName, "mypack"), "user.mypack", "USR-001")

	packs, warnings := discoverCheckPacks(dataDir)
	if len(warnings) != 0 {
		t.Fatalf("unexpected warnings: %q", warnings)
	}
	if len(packs) != 1 {
		t.Fatalf("got %d packs, want 1: %+v", len(packs), packs)
	}
	pack := packs[0]
	if pack.name != "mypack" {
		t.Errorf("name = %q, want mypack", pack.name)
	}
	if pack.namespace != "user.mypack" {
		t.Errorf("namespace = %q, want user.mypack", pack.namespace)
	}
	if want := []string{"USR-001"}; !slices.Equal(pack.ids, want) {
		t.Errorf("ids = %q, want %q", pack.ids, want)
	}
	if got := packNamespaces(packs)["user.mypack"]; got != "mypack" {
		t.Errorf("packNamespaces() = %q, want mypack", got)
	}
}

func TestDiscoverCheckPacksWrongPackage(t *testing.T) {
	dataDir := t.TempDir()
	writeRegoCheck(t, filepath.Join(dataDir, packsDirName, "wrongpkg"), "user.other", "USR-001")

	packs, warnings := discoverCheckPacks(dataDir)
	if len(packs) != 0 {
		t.Fatalf("pack with a foreign package was accepted: %+v", packs)
	}
	requireWarning(t, warnings,
		`skipping rule pack "wrongpkg"`,
		"check.rego",
		`package "user.other" must be exactly user.wrongpkg`,
	)
}

func TestDiscoverCheckPacksRejectsSubPackage(t *testing.T) {
	dataDir := t.TempDir()
	writeRegoCheck(t, filepath.Join(dataDir, packsDirName, "mypack"), "user.mypack.sub", "USR-001")

	packs, warnings := discoverCheckPacks(dataDir)
	if len(packs) != 0 {
		t.Fatalf("pack with a sub-package was accepted: %+v", packs)
	}
	requireWarning(t, warnings,
		`skipping rule pack "mypack"`,
		"check.rego",
		`package "user.mypack.sub" must be exactly user.mypack`,
	)
}

func TestDiscoverCheckPacksMissingCustomID(t *testing.T) {
	dataDir := t.TempDir()
	dir := filepath.Join(dataDir, packsDirName, "noid")
	// Trivy defaults a missing custom.id to "N/A"; the pack must be rejected
	// rather than store that as a finding's rule id.
	body := `# METADATA
# title: "Test check"
# description: "A check without a custom id."
# scope: package
# custom:
#   severity: LOW
#   provider: generic
#   service: general

package user.noid

deny[res] {
	res := "test"
}
`
	if err := os.MkdirAll(dir, 0o750); err != nil {
		t.Fatalf("create pack dir: %v", err)
	}
	if err := os.WriteFile(filepath.Join(dir, "check.rego"), []byte(body), 0o600); err != nil {
		t.Fatalf("write check file: %v", err)
	}

	packs, warnings := discoverCheckPacks(dataDir)
	if len(packs) != 0 {
		t.Fatalf("pack without a custom id was accepted: %+v", packs)
	}
	requireWarning(t, warnings,
		`skipping rule pack "noid"`,
		"check.rego",
		`has no METADATA with a custom id ("N/A")`,
	)
}

func TestDiscoverCheckPacksBuiltinCollision(t *testing.T) {
	for _, id := range []string{"DS-0004", "AVD-DS-0004"} {
		t.Run(id, func(t *testing.T) {
			dataDir := t.TempDir()
			writeRegoCheck(t, filepath.Join(dataDir, packsDirName, "shadow"), "user.shadow", id)

			packs, warnings := discoverCheckPacks(dataDir)
			if len(packs) != 0 {
				t.Fatalf("pack shadowing built-in %s was accepted: %+v", id, packs)
			}
			requireWarning(t, warnings,
				`skipping rule pack "shadow"`,
				fmt.Sprintf("check %q is already provided by Trivy's built-in checks", id),
			)
		})
	}
}

func TestDiscoverCheckPacksDuplicateID(t *testing.T) {
	dataDir := t.TempDir()
	writeRegoCheck(t, filepath.Join(dataDir, packsDirName, "alpha"), "user.alpha", "USR-002")
	writeRegoCheck(t, filepath.Join(dataDir, packsDirName, "beta"), "user.beta", "USR-002")

	packs, warnings := discoverCheckPacks(dataDir)
	if len(packs) != 1 || packs[0].name != "alpha" {
		t.Fatalf("packs = %+v, want only alpha (name order keeps the first claim)", packs)
	}
	requireWarning(t, warnings,
		`skipping rule pack "beta"`,
		`check "USR-002" is already provided by pack "alpha"`,
	)
}

func TestDiscoverCheckPacksRejectsSymlink(t *testing.T) {
	dataDir := t.TempDir()
	realDir := filepath.Join(dataDir, "elsewhere")
	writeRegoCheck(t, realDir, "user.linked", "USR-003")

	packDir := filepath.Join(dataDir, packsDirName, "linked")
	if err := os.MkdirAll(packDir, 0o750); err != nil {
		t.Fatalf("create pack dir: %v", err)
	}
	if err := os.Symlink(filepath.Join(realDir, "check.rego"), filepath.Join(packDir, "check.rego")); err != nil {
		t.Fatalf("symlink check file: %v", err)
	}

	packs, warnings := discoverCheckPacks(dataDir)
	if len(packs) != 0 {
		t.Fatalf("pack with a symlinked rule was accepted: %+v", packs)
	}
	requireWarning(t, warnings,
		`skipping rule pack "linked"`,
		"check.rego",
		"not a regular file",
	)
}

func TestDiscoverCheckPacksRejectsSubdirectory(t *testing.T) {
	dataDir := t.TempDir()
	packDir := filepath.Join(dataDir, packsDirName, "nestedpack")
	writeRegoCheck(t, packDir, "user.nestedpack", "USR-004")
	if err := os.MkdirAll(filepath.Join(packDir, "sub"), 0o750); err != nil {
		t.Fatalf("create subdirectory: %v", err)
	}

	packs, warnings := discoverCheckPacks(dataDir)
	if len(packs) != 0 {
		t.Fatalf("pack with a subdirectory was accepted: %+v", packs)
	}
	requireWarning(t, warnings,
		`skipping rule pack "nestedpack"`,
		"sub: subdirectories are not allowed in a rule pack",
	)
}

func TestDiscoverCheckPacksRejectsBadName(t *testing.T) {
	dataDir := t.TempDir()
	writeRegoCheck(t, filepath.Join(dataDir, packsDirName, "Bad_Name"), "user.Bad_Name", "USR-005")

	packs, warnings := discoverCheckPacks(dataDir)
	if len(packs) != 0 {
		t.Fatalf("pack with an invalid name was accepted: %+v", packs)
	}
	requireWarning(t, warnings,
		`skipping rule pack "Bad_Name"`,
		"the name must match",
	)
}

func TestPackForNamespace(t *testing.T) {
	namespaces := packNamespaces([]checkPack{
		{name: "a", namespace: "user.a"},
		{name: "a.b", namespace: "user.a.b"},
	})

	tests := []struct {
		namespace string
		want      string
	}{
		{namespace: "user.a.b.x", want: "a.b"},
		{namespace: "user.a.b", want: "a.b"},
		{namespace: "user.a.x", want: "a"},
		{namespace: "user.ab.x", want: ""},
		{namespace: "builtin.dockerfile.DS004", want: ""},
		{namespace: "", want: ""},
	}
	for _, tt := range tests {
		if got := packForNamespace(namespaces, tt.namespace); got != tt.want {
			t.Errorf("packForNamespace(%q) = %q, want %q", tt.namespace, got, tt.want)
		}
	}
}

func TestIsCheckFile(t *testing.T) {
	// Trivy's loader is the source of truth: it matches the suffix
	// case-sensitively, skips "_test.rego" and ignores dotfiles.
	tests := map[string]bool{
		"check.rego":      true,
		"a.b.rego":        true,
		"check.Rego":      false,
		"check.REGO":      false,
		"check.rego.bak":  false,
		"check_test.rego": false,
		".hidden.rego":    false,
		".rego":           false,
		"check.yaml":      false,
	}
	for name, want := range tests {
		if got := isCheckFile(name); got != want {
			t.Errorf("isCheckFile(%q) = %t, want %t", name, got, want)
		}
	}
}

// TestDiscoverCheckPacksIgnoresUntrackedFiles proves a file Trivy ignores is
// neither validated nor allowed to reserve a check id.
func TestDiscoverCheckPacksIgnoresUntrackedFiles(t *testing.T) {
	dataDir := t.TempDir()
	dir := filepath.Join(dataDir, packsDirName, "mixed")

	// A dotfile declaring the same id as the real check: Trivy ignores it, so
	// it must not collide.
	writePackFile(t, dir, ".hidden.rego", []byte(`
package user.mixed

deny[res] {
	res := "hidden"
}
`))
	// A test file with an invalid package: Trivy skips it, so bastion must
	// not reject the pack over it.
	testFile := `package something.else

deny[res] {
	res := http.send({})
}
`
	writePackFile(t, dir, "check_test.rego", []byte(testFile))
	writeRegoCheck(t, dir, "user.mixed", "USR-020")

	packs, warnings := discoverCheckPacks(dataDir)
	if len(warnings) != 0 {
		t.Fatalf("unexpected warnings: %q", warnings)
	}
	if len(packs) != 1 || !slices.Equal(packs[0].ids, []string{"USR-020"}) {
		t.Fatalf("packs = %+v, want the one real check", packs)
	}
}

func TestDiscoverCheckPacksRejectsUnknownSchema(t *testing.T) {
	dataDir := t.TempDir()
	dir := filepath.Join(dataDir, packsDirName, "badschema")
	writePackFile(t, dir, "check.rego", []byte(`# METADATA
# title: "Test check"
# description: "References a schema Trivy does not ship."
# scope: package
# schemas:
# - input: schema["nope"]
# custom:
#   id: USR-021
#   severity: LOW
#   provider: generic
#   service: general

package user.badschema

deny[res] {
	res := "test"
}
`))

	packs, warnings := discoverCheckPacks(dataDir)
	if len(packs) != 0 {
		t.Fatalf("pack with an unknown schema was accepted: %+v", packs)
	}
	requireWarning(t, warnings,
		`skipping rule pack "badschema"`,
		"check.rego",
		`references schema "nope"`,
	)
}

func TestDiscoverCheckPacksAcceptsKnownSchemas(t *testing.T) {
	dataDir := t.TempDir()

	// A built-in Trivy schema.
	builtinDir := filepath.Join(dataDir, packsDirName, "builtinschema")
	writePackFile(t, builtinDir, "check.rego", []byte(`# METADATA
# title: "Test check"
# description: "Uses a schema Trivy ships."
# scope: package
# schemas:
# - input: schema["dockerfile"]
# custom:
#   id: USR-022
#   severity: LOW
#   provider: generic
#   service: general

package user.builtinschema

deny[res] {
	res := "test"
}
`))

	// A schema file beside the check, as Trivy's config-check path expects.
	localDir := filepath.Join(dataDir, packsDirName, "localschema")
	writePackFile(t, localDir, "myschema.json", []byte(`{"type": "object"}`))
	writePackFile(t, localDir, "check.rego", []byte(`# METADATA
# title: "Test check"
# description: "Uses a schema file in the pack."
# scope: package
# schemas:
# - input: schema["myschema"]
# custom:
#   id: USR-023
#   severity: LOW
#   provider: generic
#   service: general

package user.localschema

deny[res] {
	res := "test"
}
`))

	packs, warnings := discoverCheckPacks(dataDir)
	if len(warnings) != 0 {
		t.Fatalf("unexpected warnings: %q", warnings)
	}
	if len(packs) != 2 {
		t.Fatalf("got %d packs, want 2: %+v", len(packs), packs)
	}
}

func TestDiscoverCheckPacksRejectsMalformedSchemaFile(t *testing.T) {
	dataDir := t.TempDir()
	dir := filepath.Join(dataDir, packsDirName, "brokenschema")
	writePackFile(t, dir, "myschema.json", []byte(`{not json`))
	writePackFile(t, dir, "check.rego", []byte(`# METADATA
# title: "Test check"
# description: "Uses a malformed schema file."
# scope: package
# schemas:
# - input: schema["myschema"]
# custom:
#   id: USR-024
#   severity: LOW
#   provider: generic
#   service: general

package user.brokenschema

deny[res] {
	res := "test"
}
`))

	packs, warnings := discoverCheckPacks(dataDir)
	if len(packs) != 0 {
		t.Fatalf("pack with a malformed schema was accepted: %+v", packs)
	}
	requireWarning(t, warnings,
		`skipping rule pack "brokenschema"`,
		"check.rego",
		`schema "myschema"`,
		"not valid JSON",
	)
}

func TestDiscoverCheckPacksRejectsForbiddenBuiltins(t *testing.T) {
	tests := []struct {
		name    string
		builtin string
		body    string
	}{
		{
			name:    "http.send",
			builtin: "http.send",
			body: `deny[res] {
	resp := http.send({"method": "get", "url": "https://example.com"})
	res := resp.status_code
}`,
		},
		{
			name:    "opa.runtime",
			builtin: "opa.runtime",
			body: `deny[res] {
	env := opa.runtime().env
	res := env["AWS_SECRET_ACCESS_KEY"]
}`,
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			dataDir := t.TempDir()
			dir := filepath.Join(dataDir, packsDirName, "escape")
			check := fmt.Sprintf(`# METADATA
# title: "Test check"
# description: "Calls a builtin a pack may not use."
# scope: package
# custom:
#   id: USR-025
#   severity: LOW
#   provider: generic
#   service: general

package user.escape

%s
`, tt.body)
			writePackFile(t, dir, "check.rego", []byte(check))

			packs, warnings := discoverCheckPacks(dataDir)
			if len(packs) != 0 {
				t.Fatalf("pack calling %s was accepted: %+v", tt.builtin, packs)
			}
			requireWarning(t, warnings,
				`skipping rule pack "escape"`,
				"check.rego",
				fmt.Sprintf("%q", tt.builtin),
			)
		})
	}
}

func TestDiscoverCheckPacksAllowsTimeNow(t *testing.T) {
	// time.now_ns is nondeterministic but only reads the clock, so it is the
	// one nondeterministic builtin a check may call.
	dataDir := t.TempDir()
	dir := filepath.Join(dataDir, packsDirName, "clock")
	check := `# METADATA
# title: "Test check"
# description: "Reads the clock."
# scope: package
# custom:
#   id: USR-026
#   severity: LOW
#   provider: generic
#   service: general

package user.clock

deny[res] {
	now := time.now_ns()
	res := sprintf("%d", [now])
}
`
	writePackFile(t, dir, "check.rego", []byte(check))

	packs, warnings := discoverCheckPacks(dataDir)
	if len(warnings) != 0 {
		t.Fatalf("unexpected warnings: %q", warnings)
	}
	if len(packs) != 1 {
		t.Fatalf("got %d packs, want 1", len(packs))
	}
}
