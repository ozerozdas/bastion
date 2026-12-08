package guard

import (
	"reflect"
	"testing"
)

// TestParsePNPMLockAliasAndPatch: an aliased or patched packages key must pin
// the registry package it installs, not the alias name.
func TestParsePNPMLockAliasAndPatch(t *testing.T) {
	data := []byte(`lockfileVersion: '9.0'
packages:
  'alias@npm:evil-dep@6.6.6':
    resolution: {integrity: sha512-x}
  'patched@patch:patched@npm%3A1.2.3#./fix.patch':
    resolution: {integrity: sha512-y}
  '@scope/alias@npm:@scope/real@2.0.0':
    resolution: {integrity: sha512-z}
`)
	pins, ok := parsePNPMLock(data)
	if !ok {
		t.Fatal("parsePNPMLock rejected the lockfile")
	}
	want := map[string][]string{
		"evil-dep":    {"6.6.6"},
		"patched":     {"1.2.3"},
		"@scope/real": {"2.0.0"},
	}
	if !reflect.DeepEqual(pins, want) {
		t.Fatalf("pins = %+v, want %+v", pins, want)
	}
}

// TestParseYarnLockAliasAndPatch: the same unwrapping for yarn's selectors.
func TestParseYarnLockAliasAndPatch(t *testing.T) {
	data := []byte(`"alias@npm:evil-dep@6.6.6":
  version: 6.6.6

"patched@patch:patched@npm%3A1.2.3#./fix.patch":
  version: 1.2.3

"scoped@npm:@scope/real@2.0.0":
  version: 2.0.0
`)
	pins, ok := parseYarnLock(data)
	if !ok {
		t.Fatal("parseYarnLock rejected the lockfile")
	}
	want := map[string][]string{
		"evil-dep":    {"6.6.6"},
		"patched":     {"1.2.3"},
		"@scope/real": {"2.0.0"},
	}
	if !reflect.DeepEqual(pins, want) {
		t.Fatalf("pins = %+v, want %+v", pins, want)
	}
}

// TestParseBunLockAlias: bun records an aliased entry under the alias, with the
// real target in the resolved string.
func TestParseBunLockAlias(t *testing.T) {
	data := []byte(`{
  "packages": {
    "alias": ["alias@npm:evil-dep@6.6.6"],
    "local": ["local@workspace:."],
  },
}`)
	pins, ok := parseBunLock(data)
	if !ok {
		t.Fatal("parseBunLock rejected the lockfile")
	}
	want := map[string][]string{"evil-dep": {"6.6.6"}}
	if !reflect.DeepEqual(pins, want) {
		t.Fatalf("pins = %+v, want %+v", pins, want)
	}
}

// TestResolvePMManifestAlias: a manifest alias names a different registry
// package than its key, and that package is the one checked.
func TestResolvePMManifestAlias(t *testing.T) {
	dir := t.TempDir()
	writeFile(t, dir, "package.json", `{"dependencies":{
		"alias":"npm:evil-dep@6.6.6",
		"@scope/alias":"npm:@scope/real@2.0.0"
	}}`)

	got := Resolve("pnpm", dir, []string{"install"})
	want := []PkgSpec{
		{Ecosystem: EcosystemNPM, Name: "@scope/real", Version: "2.0.0"},
		{Ecosystem: EcosystemNPM, Name: "evil-dep", Version: "6.6.6"},
	}
	if !reflect.DeepEqual(got.Specs, want) {
		t.Fatalf("specs = %+v, want %+v", got.Specs, want)
	}
	for _, spec := range got.Specs {
		if spec.Name == "alias" || spec.Name == "@scope/alias" {
			t.Fatalf("an alias key was checked as a package: %+v", got.Specs)
		}
	}
}
