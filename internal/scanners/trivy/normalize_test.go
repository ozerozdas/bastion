package trivy

import (
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"github.com/ozerozdas/bastion/internal/findings"
	"github.com/ozerozdas/bastion/internal/scanners"
	"github.com/ozerozdas/bastion/internal/testutil"
)

func TestNormalizeGolden(t *testing.T) {
	inputs, err := filepath.Glob(filepath.Join("..", "..", "..", "testdata", "trivy", "*", "input.json"))
	if err != nil {
		t.Fatalf("glob cases: %v", err)
	}
	if len(inputs) == 0 {
		t.Fatal("no testdata/trivy cases found")
	}

	for _, input := range inputs {
		dir := filepath.Dir(input)
		name := filepath.Base(dir)
		t.Run(name, func(t *testing.T) {
			//nolint:gosec // input is a testdata path from filepath.Glob.
			raw, err := os.ReadFile(input)
			if err != nil {
				t.Fatalf("read input: %v", err)
			}
			asset := findings.Asset{
				ID:          1,
				Kind:        findings.AssetKindPath,
				DisplayName: name,
				Ref:         filepath.ToSlash(filepath.Join("testdata", "trivy", name)),
			}
			fs, pkgs, err := New().Normalize(&scanners.RawResult{
				Scanner: "trivy",
				Version: Version,
				Raw:     raw,
			}, asset)
			if err != nil {
				t.Fatalf("Normalize: %v", err)
			}
			// The scan pipeline merges findings that share a fingerprint
			// (PROJECT_SPEC.md §5); the goldens show that merged output.
			fs = findings.Merge(fs)
			testutil.AssertJSON(t, filepath.Join(dir, "expected.json"), struct {
				Findings []findings.Finding `json:"findings"`
				Packages []findings.Package `json:"packages"`
			}{Findings: fs, Packages: pkgs})
		})
	}
}

// misconfigPackFixture is a recorded Trivy filesystem report: one check from a
// user pack (Namespace user.mypack) and one built-in Dockerfile check.
const misconfigPackFixture = `{
	"SchemaVersion": 2,
	"ArtifactType": "filesystem",
	"Results": [
		{
			"Target": "deploy/app.yaml",
			"Class": "config",
			"Type": "kubernetes",
			"Misconfigurations": [
				{
					"Type": "Kubernetes Security Check",
					"ID": "USR-001",
					"Title": "Workload runs as root",
					"Description": "The pod does not set runAsNonRoot.",
					"Message": "Container is running as root.",
					"Namespace": "user.mypack",
					"Severity": "HIGH",
					"PrimaryURL": "https://example.invalid/USR-001",
					"CauseMetadata": {"Resource": "Deployment/app"}
				},
				{
					"Type": "Dockerfile Security Check",
					"ID": "DS-0004",
					"Title": "Specify a tag in the FROM instruction",
					"Description": "The FROM instruction should pin a tag.",
					"Message": "FROM does not pin a tag.",
					"Namespace": "builtin.dockerfile.DS004",
					"Severity": "LOW",
					"CauseMetadata": {"Resource": "Dockerfile"}
				}
			]
		}
	]
}`

// TestNormalizeAttributesMisconfigRulePack pins pack attribution: a result in a
// pack's namespace carries its name, a built-in result stays empty, and the
// pack is provenance only, so the fingerprint is unchanged.
func TestNormalizeAttributesMisconfigRulePack(t *testing.T) {
	asset := findings.Asset{ID: 7, Kind: findings.AssetKindPath, DisplayName: "fixture"}
	raw := &scanners.RawResult{
		Scanner: "trivy",
		Version: Version,
		Raw:     []byte(misconfigPackFixture),
		Data:    map[string]string{"user.mypack": "mypack"},
	}
	fs, _, err := New().Normalize(raw, asset)
	if err != nil {
		t.Fatalf("Normalize: %v", err)
	}
	byRule := make(map[string]findings.Finding, len(fs))
	for _, f := range fs {
		byRule[f.RuleID] = f
	}
	if got := byRule["USR-001"].RulePack; got != "mypack" {
		t.Fatalf("USR-001 rule pack = %q, want mypack", got)
	}
	if got := byRule["DS-0004"].RulePack; got != "" {
		t.Fatalf("DS-0004 rule pack = %q, want empty (built-in)", got)
	}

	// The same findings without the pack map must fingerprint identically.
	bare, _, err := New().Normalize(&scanners.RawResult{
		Scanner: "trivy",
		Version: Version,
		Raw:     []byte(misconfigPackFixture),
	}, asset)
	if err != nil {
		t.Fatalf("Normalize without packs: %v", err)
	}
	packPrint := make(map[string]string, len(bare))
	for _, f := range bare {
		packPrint[f.RuleID] = f.Fingerprint
	}
	for _, f := range fs {
		if got := packPrint[f.RuleID]; got != f.Fingerprint {
			t.Errorf("%s fingerprint with pack = %q, without = %q", f.RuleID, f.Fingerprint, got)
		}
	}
}

func TestMaxCVSSIsDeterministic(t *testing.T) {
	tests := []struct {
		name   string
		scores map[string]cvssScore
		want   *float64
	}{
		{
			name:   "highest v3 wins regardless of map order",
			scores: map[string]cvssScore{"nvd": {V3Score: 5.3}, "redhat": {V3Score: 7.5}, "ghsa": {V3Score: 6.1}},
			want:   ptr(7.5),
		},
		{
			name:   "v3 preferred over a higher v2",
			scores: map[string]cvssScore{"nvd": {V2Score: 9.0}, "redhat": {V3Score: 7.5}},
			want:   ptr(7.5),
		},
		{
			name:   "v2 fallback when no source has v3",
			scores: map[string]cvssScore{"nvd": {V2Score: 4.3}, "redhat": {V2Score: 6.5}},
			want:   ptr(6.5),
		},
		{
			name:   "zero scores are not a value",
			scores: map[string]cvssScore{"nvd": {}, "redhat": {V3Score: 0}},
			want:   nil,
		},
		{
			name:   "no sources",
			scores: map[string]cvssScore{},
			want:   nil,
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			for i := 0; i < 20; i++ { // map iteration order varies between runs
				got := maxCVSS(tt.scores)
				switch {
				case tt.want == nil && got != nil:
					t.Fatalf("maxCVSS = %v, want nil", *got)
				case tt.want != nil && got == nil:
					t.Fatalf("maxCVSS = nil, want %v", *tt.want)
				case tt.want != nil && *got != *tt.want:
					t.Fatalf("maxCVSS = %v, want %v", *got, *tt.want)
				}
			}
		})
	}
}

func ptr(v float64) *float64 { return &v }

// TestNormalizeImageUsesPackagePath pins image locations: an OS package has no
// path and uses its name, a language package uses PkgPath, and neither ever
// falls back to the image target or a layer digest.
func TestNormalizeImageUsesPackagePath(t *testing.T) {
	const layer = "sha256:deadbeef"
	input := `{
		"SchemaVersion": 2,
		"ArtifactType": "container_image",
		"Results": [
			{
				"Target": "alpine:3.20 (alpine 3.20.3)",
				"Class": "os-pkgs",
				"Type": "alpine",
				"Vulnerabilities": [{
					"VulnerabilityID": "CVE-2024-1234",
					"PkgName": "musl",
					"InstalledVersion": "1.2.5-r0",
					"Severity": "HIGH",
					"LayerDigest": "` + layer + `"
				}]
			},
			{
				"Target": "usr/local/lib/python3.12/site-packages",
				"Class": "lang-pkgs",
				"Type": "python-pkg",
				"Vulnerabilities": [{
					"VulnerabilityID": "CVE-2024-5678",
					"PkgName": "requests",
					"PkgPath": "usr/local/lib/python3.12/site-packages/requests",
					"InstalledVersion": "2.31.0",
					"Severity": "MEDIUM",
					"LayerDigest": "` + layer + `"
				}]
			}
		]
	}`

	fs, _, err := New().Normalize(&scanners.RawResult{Raw: []byte(input)}, findings.Asset{ID: 1})
	if err != nil {
		t.Fatalf("Normalize: %v", err)
	}
	locations := make(map[string]string, len(fs))
	for _, f := range fs {
		locations[f.RuleID] = f.Location
		if f.LayerDigest != "" {
			t.Errorf("%s layer digest = %q, want empty", f.RuleID, f.LayerDigest)
		}
		if f.Location == layer || strings.Contains(f.Location, "sha256:") {
			t.Errorf("%s location = %q, want a package path or name", f.RuleID, f.Location)
		}
	}
	if got := locations["CVE-2024-1234"]; got != "musl" {
		t.Errorf("OS package location = %q, want musl", got)
	}
	if got := locations["CVE-2024-5678"]; got != "usr/local/lib/python3.12/site-packages/requests" {
		t.Errorf("language package location = %q, want its PkgPath", got)
	}
}

func TestNormalizeLicenseVersionIgnoresTargetPath(t *testing.T) {
	// The license entry is reported under "LICENSES/npm.txt" while the package
	// inventory lives under "package-lock.json". The version must still be
	// found: the lookup is keyed by package name, never by target path.
	input := `{
		"SchemaVersion": 2,
		"Results": [
			{
				"Target": "package-lock.json",
				"Class": "lang-pkgs",
				"Type": "npm",
				"Packages": [{"Name": "gpl-fixture", "Version": "1.0.0"}]
			},
			{
				"Target": "LICENSES/npm.txt",
				"Class": "license",
				"Licenses": [{"Severity": "HIGH", "Category": "restricted", "PkgName": "gpl-fixture", "FilePath": "LICENSES/npm.txt", "Name": "GPL-3.0-only"}]
			}
		]
	}`
	fs, _, err := New().Normalize(&scanners.RawResult{Raw: []byte(input)}, findings.Asset{ID: 1})
	if err != nil {
		t.Fatalf("Normalize: %v", err)
	}
	if len(fs) != 1 {
		t.Fatalf("got %d findings, want 1: %+v", len(fs), fs)
	}
	if fs[0].Type != findings.TypeLicense {
		t.Fatalf("type = %q, want license", fs[0].Type)
	}
	if fs[0].PackageVersion != "1.0.0" {
		t.Fatalf("package_version = %q, want 1.0.0", fs[0].PackageVersion)
	}
	if fs[0].Location != "LICENSES/npm.txt" {
		t.Fatalf("location = %q, want LICENSES/npm.txt", fs[0].Location)
	}
}

func TestVulnerabilityAliases(t *testing.T) {
	v := vuln{
		VulnerabilityID: "cve-2021-23337",
		VendorIDs:       []string{"ghsa-35jh-r3h4-6jhm", "CVE-2021-23337"},
		PrimaryURL:      "https://avd.aquasec.com/nvd/cve-2021-23337",
		References: []string{
			"https://nvd.nist.gov/vuln/detail/CVE-2021-23337",
			// A reference may point at a related advisory; it is not an alias.
			"https://github.com/advisories/GHSA-dddd-eeee-ffff",
		},
	}
	want := []string{"CVE-2021-23337", "GHSA-35JH-R3H4-6JHM"}
	if got := vulnerabilityAliases(v); !slices.Equal(got, want) {
		t.Fatalf("aliases = %v, want %v", got, want)
	}

	// Without a vendor id only the primary id remains: references do not add
	// ids, however many advisory URLs they contain.
	v.VendorIDs = nil
	if got := vulnerabilityAliases(v); !slices.Equal(got, []string{"CVE-2021-23337"}) {
		t.Fatalf("aliases without vendor ids = %v, want only the primary id", got)
	}
}

func TestVulnerabilityAliasesMergeWithOSV(t *testing.T) {
	// Trivy reports the CVE and names the GHSA as a vendor id; OSV reports the
	// GHSA and lists the CVE in its own aliases. The pair must become one
	// finding, with Trivy's fingerprint.
	input := `{
		"SchemaVersion": 2,
		"Results": [{
			"Target": "package-lock.json",
			"Class": "lang-pkgs",
			"Type": "npm",
			"Vulnerabilities": [{
				"VulnerabilityID": "CVE-2021-23337",
				"VendorIDs": ["GHSA-35jh-r3h4-6jhm"],
				"PkgName": "lodash",
				"InstalledVersion": "4.17.20",
				"Title": "Command injection in lodash",
				"Severity": "HIGH"
			}]
		}]
	}`
	fs, _, err := New().Normalize(&scanners.RawResult{Raw: []byte(input)}, findings.Asset{ID: 1})
	if err != nil {
		t.Fatalf("Normalize: %v", err)
	}
	if len(fs) != 1 {
		t.Fatalf("got %d findings, want 1", len(fs))
	}
	trivyFinding := fs[0]

	osvFinding := findings.Finding{
		AssetID:        1,
		Type:           findings.TypeVulnerability,
		RuleID:         "GHSA-35JH-R3H4-6JHM",
		Severity:       findings.SeverityHigh,
		Title:          "Command injection in lodash",
		PackageName:    "lodash",
		PackageVersion: "4.17.20",
		Ecosystem:      "npm",
		Location:       "package-lock.json",
		Scanner:        "osv",
		Aliases:        []string{"CVE-2021-23337"},
	}
	osvFinding.Fingerprint = findings.Fingerprint(osvFinding.AssetID, osvFinding)

	got := findings.Merge([]findings.Finding{trivyFinding, osvFinding})
	if len(got) != 1 {
		t.Fatalf("got %d findings, want 1: %+v", len(got), got)
	}
	if got[0].Fingerprint != trivyFinding.Fingerprint || got[0].Scanner != "trivy" {
		t.Errorf("kept %q/%q, want Trivy's finding", got[0].Scanner, got[0].Fingerprint)
	}
	if want := []string{"osv", "trivy"}; !slices.Equal(got[0].Scanners, want) {
		t.Errorf("scanners = %v, want %v", got[0].Scanners, want)
	}
}

func TestImageSourceReadsOCILabels(t *testing.T) {
	raw := &scanners.RawResult{
		Scanner: "trivy",
		Version: Version,
		Raw: []byte(`{
			"SchemaVersion": 2,
			"ArtifactType": "container_image",
			"Metadata": {
				"ImageConfig": {
					"config": {
						"Labels": {
							"org.opencontainers.image.source": "https://github.com/acme/api.git",
							"org.opencontainers.image.revision": " 9f2c1ab "
						}
					}
				}
			},
			"Results": []
		}`),
	}

	got := New().ImageSource(raw)
	if got.URL != "https://github.com/acme/api.git" {
		t.Fatalf("source = %q, want the OCI source label", got.URL)
	}
	if got.Revision != "9f2c1ab" {
		t.Fatalf("revision = %q, want the trimmed OCI revision label", got.Revision)
	}
}

func TestImageSourceWithoutLabels(t *testing.T) {
	for name, raw := range map[string]*scanners.RawResult{
		"nil":           nil,
		"no json":       {Scanner: "trivy"},
		"labels absent": {Scanner: "trivy", Raw: []byte(`{"ArtifactType": "container_image", "Results": []}`)},
		"not json":      {Scanner: "trivy", Raw: []byte(`not a report`)},
	} {
		t.Run(name, func(t *testing.T) {
			if got := New().ImageSource(raw); got.URL != "" || got.Revision != "" {
				t.Fatalf("ImageSource = %+v, want the zero value", got)
			}
		})
	}
}

func TestImageSourceReadsDetectedOS(t *testing.T) {
	raw := &scanners.RawResult{Raw: []byte(`{"Metadata":{"OS":{"Family":"alpine","Name":"3.18.4"}}}`)}
	got := (&Scanner{}).ImageSource(raw)
	if got.OSFamily != "alpine" || got.OSName != "3.18.4" {
		t.Fatalf("ImageSource = %+v", got)
	}
}
