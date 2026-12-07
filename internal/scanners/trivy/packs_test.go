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
		`package "user.other" must be user.wrongpkg`,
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
