package reports

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"unicode/utf8"

	"github.com/ozerozdas/bastion/internal/epss"
	"github.com/ozerozdas/bastion/internal/findings"
	"github.com/ozerozdas/bastion/internal/store/sqlcdb"
)

// Finding status values (findings.status and the effective status the API
// reports). Any finding_states decision reports a finding as ignored.
const (
	FindingStatusOpen    = "open"
	FindingStatusIgnored = "ignored"
)

// ErrInvalid marks input the service refuses; handlers map it to HTTP 400.
var ErrInvalid = errors.New("reports: invalid filter")

// Filter narrows the latest-findings list. The zero value means every asset and
// every enum value; AssetID 0 means "all assets". Query is a case-insensitive
// substring of the title, rule id, package name or file path; empty matches
// everything. Fingerprint, when set, matches that one finding exactly.
type Filter struct {
	AssetID     int64
	Fingerprint string
	Severity    string
	Type        string
	Status      string
	// DecidedBy keeps only decisions made by user or agent; empty keeps all.
	DecidedBy string
	// Fix keeps findings with a known fix (available) or without one (none).
	Fix string
	// Dependency keeps findings of direct or indirect dependencies.
	Dependency string
	// HideTests drops findings in test, fixture and example paths.
	HideTests bool
	// HideMaintenance drops licence and outdated-package findings.
	HideMaintenance bool
	Query           string
}

// MaxQueryLength caps the search text. Longer input is refused rather than
// truncated, so the caller knows the search it sees is the search it sent.
const MaxQueryLength = 200

// Finding is one normalized finding of an asset's latest succeeded scan. Unset
// optional fields stay empty strings, so the API can omit them.
type Finding struct {
	ID             int64
	AssetID        int64
	ScanID         int64
	Fingerprint    string
	Type           string
	Severity       string
	Title          string
	RuleID         string
	PackageName    string
	PackageVersion string
	FixedVersion   string
	Ecosystem      string
	Location       string
	Occurrences    int
	Scanner        string
	Scanners       []string
	// CWE lists the Common Weakness Enumeration ids the finding maps to, as
	// canonical "CWE-<n>" strings; empty when the scanner reported none.
	CWE []string
	// RulePack names the user rule pack that produced a SAST finding (#205);
	// empty for bundled rules and non-SAST findings.
	RulePack string
	Status   string
	State    string
	Reason   string
	// DecidedBy is who made the decision: user or agent, empty without one.
	DecidedBy string
	// RuleRef is the suppression rule that closed the finding, 0 without one.
	RuleRef int64
	// ExpiresAt is the canonical expiry of the decision, empty when it has
	// none. Expired is true when the decision exists but its expiry passed:
	// Status is open again, while State keeps the stale decision for the UI.
	ExpiresAt       string
	Expired         bool
	FirstSeenScanID *int64
	Description     string
	References      []string
	// EPSS is the CVE's exploit prediction from the cached FIRST.org feed.
	// Nil when the feed is off, not downloaded yet, or does not score the
	// finding's rule id.
	EPSS *epss.Score
	// Reachability is govulncheck's answer for a Go vulnerability (#37):
	// reachable, unreachable or unknown. Empty when the opt-in enrichment was
	// off for the scan that produced the finding.
	Reachability findings.Reachability
	// LicencePolicy is the effective allow/deny rule that matched a licence
	// finding (#39): "allow", "deny", or empty when no rule applies. Allow
	// findings are hidden before they reach this read model; deny findings are
	// shown with a raised severity.
	LicencePolicy string
}

// Page bounds one page of the latest-findings list. In grouped view a row is
// one rule and type.
const (
	// DefaultFindingLimit is the page size when the caller does not ask for one.
	DefaultFindingLimit = 50
	// MaxFindingLimit caps one page, so a client cannot ask for the whole table.
	MaxFindingLimit = 500
)

// Sort columns the latest-findings list accepts. The SQL maps these names onto
// fixed ORDER BY keys, so the column is never interpolated into the query.
const (
	SortSeverity = "severity"
	SortTitle    = "title"
	SortPackage  = "package"
	SortProject  = "project"
	SortType     = "type"
)

// Sort orders the latest findings. The zero value keeps the default order, most
// severe first. Order is "asc" or "desc"; empty means ascending.
type Sort struct {
	Column string
	Order  string
}

// Validate rejects a column or direction the list cannot answer.
func (s Sort) Validate() error {
	switch s.Column {
	case "", SortSeverity, SortTitle, SortPackage, SortProject, SortType:
	default:
		return fmt.Errorf("%w: sort %q is not one of %s, %s, %s, %s, %s", ErrInvalid,
			s.Column, SortSeverity, SortTitle, SortPackage, SortProject, SortType)
	}
	if s.Column != "" && s.Order != "" && s.Order != "asc" && s.Order != "desc" {
		return fmt.Errorf("%w: order %q is not one of asc, desc", ErrInvalid, s.Order)
	}
	return nil
}

// params converts the sort to the query's numeric key and direction: 0 keeps
// the default order, and the keys match ListLatestFindings' ORDER BY.
func (s Sort) params() (key, order int64, err error) {
	if err := s.Validate(); err != nil {
		return 0, 0, err
	}
	switch s.Column {
	case SortSeverity:
		key = 1
	case SortTitle:
		key = 2
	case SortPackage:
		key = 3
	case SortProject:
		key = 4
	case SortType:
		key = 5
	}
	if s.Order == "desc" {
		order = 1
	}
	return key, order, nil
}

// Page is a limit/offset window over the latest-findings list.
type Page struct {
	Limit  int
	Offset int
}

// Validate reports whether the window is one the list accepts.
func (p Page) Validate() error {
	if p.Limit < 1 || p.Limit > MaxFindingLimit {
		return fmt.Errorf("%w: limit must be between 1 and %d", ErrInvalid, MaxFindingLimit)
	}
	if p.Offset < 0 {
		return fmt.Errorf("%w: offset must be 0 or greater", ErrInvalid)
	}
	return nil
}

// allRows is SQLite's "no upper bound" limit. Internal callers that need every
// row (the fix plan and the export) pass it instead of a page size.
const allRows = -1

// GroupPage is one page of the grouped list. Total counts groups; TotalFindings
// counts the findings behind every group, not just this page.
type GroupPage struct {
	Groups        []FindingGroup
	Total         int
	TotalFindings int
}

// Findings lists the findings of the most recent succeeded scan of every
// non-archived asset, most severe first, with the effective status: a
// finding_states decision for the same asset and fingerprint reports the
// finding as ignored and fills State and Reason.
func (s *Service) Findings(ctx context.Context, filter Filter) ([]Finding, error) {
	return s.listFindings(ctx, filter, Sort{}, allRows, 0)
}

// FindingsPage lists one page of the latest findings and the number of rows the
// filters match, ignoring the window.
func (s *Service) FindingsPage(ctx context.Context, filter Filter, page Page, by Sort) ([]Finding, int, error) {
	if err := page.Validate(); err != nil {
		return nil, 0, err
	}
	if err := by.Validate(); err != nil {
		return nil, 0, err
	}

	countParams, err := filter.countParams(s.expiryNow())
	if err != nil {
		return nil, 0, err
	}
	count, err := sqlcdb.New(s.db).CountLatestFindings(ctx, countParams)
	if err != nil {
		return nil, 0, fmt.Errorf("reports: count findings: %w", err)
	}

	findings, err := s.listFindings(ctx, filter, by, int64(page.Limit), int64(page.Offset))
	if err != nil {
		return nil, 0, err
	}
	return findings, int(count), nil
}

// GroupedFindings folds the latest findings into one row per rule and type and
// cuts the requested window from the groups.
func (s *Service) GroupedFindings(ctx context.Context, filter Filter, page Page, by Sort) (GroupPage, error) {
	if err := page.Validate(); err != nil {
		return GroupPage{}, err
	}
	if err := by.Validate(); err != nil {
		return GroupPage{}, err
	}

	// ponytail: grouping folds the whole filtered list in memory before the
	// page is cut, because a group's members span projects and a SQL GROUP BY
	// would still have to rebuild every member row. The ceiling is the latest
	// findings of the fleet; move the grouping into SQL if it reaches six
	// figures.
	all, err := s.Findings(ctx, filter)
	if err != nil {
		return GroupPage{}, err
	}
	groups := GroupFindings(all)
	sortGroups(groups, by)

	start := page.Offset
	if start > len(groups) {
		start = len(groups)
	}
	end := start + page.Limit
	if end > len(groups) {
		end = len(groups)
	}

	return GroupPage{
		Groups:        groups[start:end],
		Total:         len(groups),
		TotalFindings: len(all),
	}, nil
}

// listFindings reads the latest findings with the window limit and offset.
func (s *Service) listFindings(ctx context.Context, filter Filter, by Sort, limit, offset int64) ([]Finding, error) {
	params, err := filter.params(s.expiryNow(), by, limit, offset)
	if err != nil {
		return nil, err
	}

	rows, err := sqlcdb.New(s.db).ListLatestFindings(ctx, params)
	if err != nil {
		return nil, fmt.Errorf("reports: list findings: %w", err)
	}

	out := make([]Finding, 0, len(rows))
	for _, row := range rows {
		references, err := decodeReferences(row.ReferencesJSON)
		if err != nil {
			return nil, fmt.Errorf("reports: finding %d: %w", row.ID, err)
		}
		scanners, err := decodeScanners(row.Scanners)
		if err != nil {
			return nil, fmt.Errorf("reports: finding %d: %w", row.ID, err)
		}
		cwe, err := decodeCWE(row.CWE)
		if err != nil {
			return nil, fmt.Errorf("reports: finding %d: %w", row.ID, err)
		}
		finding := Finding{
			ID:             row.ID,
			AssetID:        row.AssetID,
			ScanID:         row.ScanID,
			Fingerprint:    row.Fingerprint,
			Type:           row.Type,
			Severity:       row.Severity,
			Title:          row.Title,
			RuleID:         row.RuleID.String,
			PackageName:    row.PackageName.String,
			PackageVersion: row.PackageVersion.String,
			FixedVersion:   row.FixedVersion.String,
			Ecosystem:      row.Ecosystem.String,
			Location:       row.Location.String,
			Occurrences:    int(row.Occurrences),
			Scanner:        row.Scanner,
			Scanners:       scanners,
			CWE:            cwe,
			RulePack:       row.RulePack.String,
			Status:         row.Status,
			State:          row.State.String,
			Reason:         row.Reason.String,
			DecidedBy:      row.DecidedBy.String,
			RuleRef:        row.RuleRef.Int64,
			ExpiresAt:      row.ExpiresAt.String,
			Expired:        row.Expired != 0,
			Description:    row.Description.String,
			References:     references,
			Reachability:   findings.Reachability(row.Reachability.String),
			LicencePolicy:  licencePolicyValue(row.LicencePolicy),
		}
		if row.FirstSeenScanID.Valid {
			firstSeen := row.FirstSeenScanID.Int64
			finding.FirstSeenScanID = &firstSeen
		}
		s.enrich(&finding)
		out = append(out, finding)
	}
	return out, nil
}

// enrich attaches the CVE's EPSS score when the feed is on and scores it. It is
// a read-time join: the database never stores a stale score.
func (s *Service) enrich(finding *Finding) {
	if s.epss == nil || finding.RuleID == "" {
		return
	}
	if score, ok := s.epss.Lookup(finding.RuleID); ok {
		finding.EPSS = &score
	}
}

// params validates the filter and converts it to the query's nullable
// arguments: a nil interface means "no filter" in ListLatestFindings. now is
// the clock the query compares a decision's expiry with.
func (f Filter) params(now string, by Sort, limit, offset int64) (sqlcdb.ListLatestFindingsParams, error) {
	params := sqlcdb.ListLatestFindingsParams{Now: now, Limit: limit, Offset: offset}
	if err := f.validate(); err != nil {
		return params, err
	}
	key, order, err := by.params()
	if err != nil {
		return params, err
	}
	params.Sort, params.Order = key, order

	if f.AssetID > 0 {
		params.AssetID = f.AssetID
	}
	params.Fingerprint = nullable(f.Fingerprint)
	params.Severity = nullable(f.Severity)
	params.Type = nullable(f.Type)
	params.Status = nullable(f.Status)
	params.DecidedBy = nullable(f.DecidedBy)
	params.Fix = nullable(f.Fix)
	params.Dependency = nullable(f.Dependency)
	params.HideTests = flag(f.HideTests)
	params.HideMaintenance = flag(f.HideMaintenance)
	params.Query = f.likePattern()

	return params, nil
}

// countParams validates the filter and converts it to CountLatestFindings'
// arguments, which mirror ListLatestFindings' filters without the window.
func (f Filter) countParams(now string) (sqlcdb.CountLatestFindingsParams, error) {
	params := sqlcdb.CountLatestFindingsParams{Now: now}
	if err := f.validate(); err != nil {
		return params, err
	}

	if f.AssetID > 0 {
		params.AssetID = f.AssetID
	}
	params.Fingerprint = nullable(f.Fingerprint)
	params.Severity = nullable(f.Severity)
	params.Type = nullable(f.Type)
	params.Status = nullable(f.Status)
	params.DecidedBy = nullable(f.DecidedBy)
	params.Fix = nullable(f.Fix)
	params.Dependency = nullable(f.Dependency)
	params.HideTests = flag(f.HideTests)
	params.HideMaintenance = flag(f.HideMaintenance)
	params.Query = f.likePattern()

	return params, nil
}

// validate rejects a filter the list cannot answer.
func (f Filter) validate() error {
	if f.AssetID < 0 {
		return fmt.Errorf("%w: asset_id must be positive", ErrInvalid)
	}
	if utf8.RuneCountInString(strings.TrimSpace(f.Query)) > MaxQueryLength {
		return fmt.Errorf("%w: q must be at most %d characters", ErrInvalid, MaxQueryLength)
	}
	if f.DecidedBy != "" && f.DecidedBy != "user" && f.DecidedBy != "agent" {
		return fmt.Errorf("%w: decided_by %q is not one of user, agent", ErrInvalid, f.DecidedBy)
	}
	if f.Fix != "" && f.Fix != "available" && f.Fix != "none" {
		return fmt.Errorf("%w: fix %q is not one of available, none", ErrInvalid, f.Fix)
	}
	if f.Dependency != "" && f.Dependency != "direct" && f.Dependency != "indirect" {
		return fmt.Errorf("%w: dependency %q is not one of direct, indirect", ErrInvalid, f.Dependency)
	}
	return validateEnums(f.Severity, f.Type, f.Status)
}

// flag renders a boolean filter as the integer the query compares.
func flag(on bool) int64 {
	if on {
		return 1
	}
	return 0
}

// likePattern turns the search text into a LIKE pattern, or nil for no filter.
// The text is trimmed, then % and _ (and the escape character itself) are
// escaped so the caller searches for them literally.
func (f Filter) likePattern() interface{} {
	query := strings.TrimSpace(f.Query)
	if query == "" {
		return nil
	}
	escaped := strings.NewReplacer(`\`, `\\`, `%`, `\%`, `_`, `\_`).Replace(query)
	return "%" + escaped + "%"
}

// validateEnums rejects an enum value no filter accepts. The message names the
// rejected value, because the caller sees it as a problem detail.
func validateEnums(severity, kind, status string) error {
	if severity != "" && !validSeverity(severity) {
		return fmt.Errorf("%w: severity %q is not one of %s, %s, %s, %s, %s", ErrInvalid,
			severity, findings.SeverityCritical, findings.SeverityHigh, findings.SeverityMedium,
			findings.SeverityLow, findings.SeverityUnknown)
	}
	if kind != "" && !validType(kind) {
		return fmt.Errorf("%w: type %q is not one of %s, %s, %s, %s, %s, %s, %s", ErrInvalid,
			kind, findings.TypeVulnerability, findings.TypeSecret, findings.TypeOutdated,
			findings.TypeMisconfig, findings.TypeLicense, findings.TypeMalware, findings.TypeSAST)
	}
	if status != "" && status != FindingStatusOpen && status != FindingStatusIgnored {
		return fmt.Errorf("%w: status %q is not one of %s, %s", ErrInvalid,
			status, FindingStatusOpen, FindingStatusIgnored)
	}
	return nil
}

// nullable turns an empty filter value into a nil query argument, which the
// generated SQL reads as "no filter".
func nullable(value string) interface{} {
	if value == "" {
		return nil
	}
	return value
}

func validSeverity(severity string) bool {
	switch findings.Severity(severity) {
	case findings.SeverityCritical, findings.SeverityHigh, findings.SeverityMedium,
		findings.SeverityLow, findings.SeverityUnknown:
		return true
	}
	return false
}

func validType(kind string) bool {
	switch findings.Type(kind) {
	case findings.TypeVulnerability, findings.TypeSecret, findings.TypeOutdated,
		findings.TypeMisconfig, findings.TypeLicense, findings.TypeMalware, findings.TypeSAST:
		return true
	}
	return false
}

// decodeReferences reads the stored references_json list. An absent or empty
// column is an empty list, never nil, so the API always serializes [].
// decodeReferences decodes the stored reference list into an always-present
// slice, so the API can return [] rather than null.
func decodeReferences(raw string) ([]string, error) {
	references := make([]string, 0)
	if raw == "" {
		return references, nil
	}
	if err := json.Unmarshal([]byte(raw), &references); err != nil {
		return nil, fmt.Errorf("decode references %q: %w", raw, err)
	}
	if references == nil {
		references = make([]string, 0)
	}
	return references, nil
}

// decodeScanners decodes the JSON array of scanners that reported a finding.
// The column default is "[]", so an old row yields an empty slice.
func decodeScanners(raw string) ([]string, error) {
	scanners := make([]string, 0)
	if raw == "" {
		return scanners, nil
	}
	if err := json.Unmarshal([]byte(raw), &scanners); err != nil {
		return nil, fmt.Errorf("decode scanners %q: %w", raw, err)
	}
	if scanners == nil {
		scanners = make([]string, 0)
	}
	return scanners, nil
}

// decodeCWE decodes the JSON array of CWE ids stored with a finding. The column
// default is "[]", so an old row yields an empty slice.
func decodeCWE(raw string) ([]string, error) {
	ids := make([]string, 0)
	if raw == "" {
		return ids, nil
	}
	if err := json.Unmarshal([]byte(raw), &ids); err != nil {
		return nil, fmt.Errorf("decode cwe %q: %w", raw, err)
	}
	if ids == nil {
		ids = make([]string, 0)
	}
	return ids, nil
}

// licencePolicyValue reads the generated query's licence_policy column. sqlc
// types a CASE expression as any; an absent or non-string value is no rule.
func licencePolicyValue(value any) string {
	action, _ := value.(string)
	return action
}
