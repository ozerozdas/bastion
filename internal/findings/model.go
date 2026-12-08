// Package findings holds bastion's normalized data model, fingerprinting and
// scan diffing (PROJECT_SPEC.md §5).
//
// Scanner adapters translate their native output into these types; everything
// downstream (store, reports, API) works only with these types.
package findings

import (
	"slices"
	"strings"

	"github.com/ozerozdas/bastion/internal/scanners"
)

// Type is the kind of finding.
type Type string

// Finding types from PROJECT_SPEC.md §5.
const (
	TypeVulnerability Type = "vulnerability"
	TypeSecret        Type = "secret"
	TypeOutdated      Type = "outdated"
	TypeMisconfig     Type = "misconfig"
	TypeLicense       Type = "license"
	TypeMalware       Type = "malware"
	TypeSAST          Type = "sast"
)

// Severity is the normalized severity scale. Scanner-specific levels are
// mapped onto it; unknown input becomes SeverityUnknown rather than being
// dropped or upgraded.
type Severity string

// Severity levels from PROJECT_SPEC.md §5.
const (
	SeverityCritical Severity = "critical"
	SeverityHigh     Severity = "high"
	SeverityMedium   Severity = "medium"
	SeverityLow      Severity = "low"
	SeverityUnknown  Severity = "unknown"
)

// AssetKind is the kind of artifact a finding belongs to.
type AssetKind string

// Asset kinds from PROJECT_SPEC.md §5.
const (
	AssetKindRepo  AssetKind = "repo"
	AssetKindImage AssetKind = "image"
	AssetKindPath  AssetKind = "path"
)

// Reachability says whether a Go vulnerability's vulnerable function is
// actually called (PROJECT_SPEC.md §1.6). It is set by the opt-in govulncheck
// enrichment, which runs per scan, so it describes this scan's workspace rather
// than the asset. It is empty for findings the enrichment does not cover.
type Reachability string

// Reachability states reported by govulncheck.
const (
	// ReachabilityReachable means a call trace reaches a vulnerable function.
	ReachabilityReachable Reachability = "reachable"
	// ReachabilityUnreachable means govulncheck analyzed the module and found
	// the advisory only at package or module level.
	ReachabilityUnreachable Reachability = "unreachable"
	// ReachabilityUnknown means no answer: govulncheck could not run, did not
	// know the advisory, or did not finish for this module.
	ReachabilityUnknown Reachability = "unknown"
)

// Asset is the scanned artifact a finding belongs to.
type Asset struct {
	ID          int64     `json:"id"`
	Kind        AssetKind `json:"kind"`
	DisplayName string    `json:"display_name"`
	Ref         string    `json:"ref"`
}

// Finding is one normalized finding. Every field maps to a §5 findings column
// except LayerDigest, which is display-only provenance.
type Finding struct {
	AssetID  int64    `json:"asset_id"`
	Type     Type     `json:"type"`
	RuleID   string   `json:"rule_id"`
	Severity Severity `json:"severity"`
	Title    string   `json:"title"`

	PackageName    string `json:"package_name,omitempty"`
	PackageVersion string `json:"package_version,omitempty"`
	FixedVersion   string `json:"fixed_version,omitempty"`
	Ecosystem      string `json:"ecosystem,omitempty"`

	// Location is "file", "file:line" or, for image findings, the package path
	// inside the image. It is never a layer digest.
	Location string   `json:"location,omitempty"`
	CVSS     *float64 `json:"cvss,omitempty"`

	Description string   `json:"description,omitempty"`
	References  []string `json:"references,omitempty"`
	// CWE lists the Common Weakness Enumeration ids the finding maps to, as
	// canonical "CWE-<n>" strings. It is empty when the scanner reported none.
	CWE []string `json:"cwe,omitempty"`
	// RulePack names the user rule pack that produced a SAST or Trivy
	// misconfiguration finding (#205). It is empty for bundled rules and for
	// every other finding type. It is provenance only and is deliberately
	// excluded from Fingerprint.
	RulePack string `json:"rule_pack,omitempty"`

	// Scanner is the primary scanner: the one whose fingerprint is stored and
	// which scan diffs and finding states key on.
	Scanner string `json:"scanner"`
	// Scanners lists every scanner that reported the finding. A finding
	// deduplicated across scanners (Trivy and OSV) keeps Trivy's fingerprint
	// and lists both here. Merge fills it; a finding from one scanner has a
	// single entry.
	Scanners []string `json:"scanners,omitempty"`
	// Aliases are the advisory ids that identify the same issue (for example a
	// CVE and its GHSA). They are used only to merge findings across scanners
	// before persistence, so they are never stored.
	Aliases []string `json:"-"`
	// Match is the redacted secret (first 4 chars plus "****"); raw secrets are
	// never stored. Empty for non-secret findings.
	Match string `json:"match,omitempty"`
	// SecretHMAC is hex(HMAC-SHA256(local_key, secret)) for secret findings.
	// It identifies a secret across scans without persisting it.
	SecretHMAC string `json:"secret_hmac,omitempty"`
	// SnippetHash is a SAST finding's digest of the normalized matched snippet.
	// It contributes to Fingerprint instead of the line number, so shifting
	// lines do not make an unchanged finding look new. It is never stored.
	SnippetHash string `json:"-"`
	// LayerDigest records which image layer produced an image finding. It is
	// provenance only and is deliberately excluded from Fingerprint.
	LayerDigest string `json:"layer_digest,omitempty"`
	// Reachability is whether the vulnerable Go function is called, as the
	// opt-in govulncheck enrichment saw it for this scan. Empty when the
	// enrichment did not run or the finding is not Go.
	Reachability Reachability `json:"reachability,omitempty"`

	Fingerprint string `json:"fingerprint"`
	// Occurrences counts the raw findings inside one scan that share this
	// fingerprint (PROJECT_SPEC.md §5: one finding per fingerprint per scan).
	// Merge sets it; a finding that occurred once has 1.
	Occurrences int `json:"occurrences"`
}

// Package is one SBOM entry reported by a scanner.
type Package struct {
	Ecosystem string `json:"ecosystem"`
	Name      string `json:"name"`
	Version   string `json:"version"`
	PURL      string `json:"purl,omitempty"`
	Path      string `json:"path,omitempty"`
	// Direct is nil when the scanner does not report a direct/transitive
	// relationship.
	Direct *bool `json:"direct,omitempty"`
}

// Normalizer maps one scanner's raw output into bastion's model.
type Normalizer interface {
	Normalize(raw *scanners.RawResult, asset Asset) ([]Finding, []Package, error)
}

// ParseSeverity maps scanner severity strings onto the normalized scale.
func ParseSeverity(s string) Severity {
	switch Severity(strings.ToLower(strings.TrimSpace(s))) {
	case SeverityCritical:
		return SeverityCritical
	case SeverityHigh:
		return SeverityHigh
	case SeverityMedium:
		return SeverityMedium
	case SeverityLow:
		return SeverityLow
	default:
		return SeverityUnknown
	}
}

// SortFindings orders findings deterministically for golden output and stable
// persistence.
func SortFindings(list []Finding) {
	slices.SortFunc(list, func(a, b Finding) int {
		if c := strings.Compare(string(a.Type), string(b.Type)); c != 0 {
			return c
		}
		if c := strings.Compare(a.RuleID, b.RuleID); c != 0 {
			return c
		}
		if c := strings.Compare(a.PackageName, b.PackageName); c != 0 {
			return c
		}
		if c := strings.Compare(a.Ecosystem, b.Ecosystem); c != 0 {
			return c
		}
		if c := strings.Compare(a.Location, b.Location); c != 0 {
			return c
		}
		return strings.Compare(a.Fingerprint, b.Fingerprint)
	})
}

// SortPackages orders SBOM entries deterministically.
func SortPackages(list []Package) {
	slices.SortFunc(list, func(a, b Package) int {
		if c := strings.Compare(a.Ecosystem, b.Ecosystem); c != 0 {
			return c
		}
		if c := strings.Compare(a.Name, b.Name); c != 0 {
			return c
		}
		if c := strings.Compare(a.Version, b.Version); c != 0 {
			return c
		}
		if c := strings.Compare(a.Path, b.Path); c != 0 {
			return c
		}
		return strings.Compare(a.PURL, b.PURL)
	})
}
