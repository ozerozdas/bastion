package guard

import (
	"bytes"
	"encoding/json"
	"flag"
	"os"
	"strings"
	"testing"
)

var updateGuardStaticGolden = flag.Bool("update", false, "update the guard static-pass golden file")

func TestScanProjectGolden(t *testing.T) {
	signals := ScanProject("../../testdata/guard/npm/hooks")

	var out bytes.Buffer
	encoder := json.NewEncoder(&out)
	encoder.SetIndent("", "  ")
	if err := encoder.Encode(signals); err != nil {
		t.Fatalf("encode signals: %v", err)
	}

	const golden = "../../testdata/guard/npm/signals.golden.json"
	if *updateGuardStaticGolden {
		if err := os.WriteFile(golden, out.Bytes(), 0o600); err != nil {
			t.Fatalf("update golden: %v", err)
		}
		return
	}
	want, err := os.ReadFile(golden)
	if err != nil {
		t.Fatalf("read golden: %v", err)
	}
	if !bytes.Equal(out.Bytes(), want) {
		t.Fatalf("signals changed; got:\n%s\nwant:\n%s\nrerun with -update and explain why in the PR", out.String(), want)
	}
}

func TestScanProjectClean(t *testing.T) {
	if signals := ScanProject("../../testdata/guard/npm/clean"); len(signals) != 0 {
		t.Fatalf("signals = %+v, want none for a clean project", signals)
	}
}

func TestScanProjectReportsRegistryVariants(t *testing.T) {
	tests := map[string]string{
		"scoped registry":       "@scope:registry=https://registry.example.test/\n",
		"interpolated registry": "registry=${NPM_REGISTRY}\n",
		"trailing path":         "registry=https://registry.example.test/npm/\n",
	}

	for name, npmrc := range tests {
		t.Run(name, func(t *testing.T) {
			dir := t.TempDir()
			writeFile(t, dir, ".npmrc", npmrc)
			signals := ScanProject(dir)
			if len(signals) != 1 || !strings.Contains(signals[0].Message, "custom registry") {
				t.Fatalf("signals = %+v, want one custom-registry signal", signals)
			}
		})
	}
}

func TestScanProjectIgnoresCommentsAndUnknownLines(t *testing.T) {
	dir := t.TempDir()
	writeFile(t, dir, ".npmrc", "# registry=https://registry.example.test/\n;registry=https://other.test/\nnot-a-setting\nregistry=https://registry.npmjs.org\nignore-scripts=True\n")
	if signals := ScanProject(dir); len(signals) != 0 {
		t.Fatalf("signals = %+v, want none", signals)
	}
}

func TestScanProjectToleratesMalformedFiles(t *testing.T) {
	dir := t.TempDir()
	writeFile(t, dir, "package.json", "{not json")
	writeFile(t, dir, ".npmrc", strings.Repeat("x", maxNPMRCBytes+1))
	if signals := ScanProject(dir); len(signals) != 0 {
		t.Fatalf("signals = %+v, want none for malformed or oversized files", signals)
	}
}

func TestDependencyKind(t *testing.T) {
	tests := map[string]string{
		"github:user/repo":          "git",
		"git+https://host/repo.git": "git",
		"git://host/repo":           "git",
		"git@host:user/repo.git":    "git",
		"user/repo":                 "git",
		"user/repo#v1.2.3":          "git",
		"https://host/pkg.tgz":      "tarball",
		"file:./vendor/pkg.tgz":     "tarball",
		"file:../sibling":           "",
		"^1.2.3":                    "",
		"latest":                    "",
		"@scope/pkg":                "",
		"npm:left-pad@1.0.0":        "",
	}
	for spec, want := range tests {
		if got := dependencyKind(spec); got != want {
			t.Fatalf("dependencyKind(%q) = %q, want %q", spec, got, want)
		}
	}
}
