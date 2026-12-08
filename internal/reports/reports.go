// Package reports aggregates findings for the Dashboard (PROJECT_SPEC.md §6,
// §7.1) and backs the latest-findings list.
//
// Every aggregate counts only open findings of each non-archived asset's most
// recent succeeded scan: a failed, canceled or running scan never shadows the
// last complete report. A finding_states decision hides its finding everywhere;
// the queries compute the effective status exactly like the findings list.
// Because a decision is keyed on (asset_id, fingerprint) it also applies to
// scans older than the decision, so the trend shows what is open today, not
// what was open then — ignoring a finding removes it from past points too.
package reports

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"sync"
	"time"

	"github.com/ozerozdas/bastion/internal/epss"
	"github.com/ozerozdas/bastion/internal/findings"
	"github.com/ozerozdas/bastion/internal/store"
	"github.com/ozerozdas/bastion/internal/store/sqlcdb"
)

// Service answers the report queries. It is safe for concurrent use: *sql.DB
// is.
type Service struct {
	db *sql.DB
	// epss enriches findings at read time, so a refreshed feed applies to
	// stored findings without rewriting the database. Nil means no EPSS.
	epss EPSSLookup
	// now decides whether a finding_states decision has expired (#32). Tests
	// pin it; the queries receive its value, never the database clock.
	now func() time.Time
	// newGitHub and tokens back the fix plan pull request endpoint (#47). Both
	// nil means the endpoint answers "not configured".
	newGitHub PullRequestClientFactory
	tokens    GitTokenSource
	// scans queues the branch scan a fix plan verification runs (#207). Nil
	// means the verify endpoint answers "not configured".
	scans ScanEnqueuer
	// verifyLocks serializes the check-and-queue of a fix plan verification per
	// asset and step. bastion is one local process behind the serve lock, so an
	// in-process lock is enough; without it two concurrent clicks both see no
	// verification and both queue a scan.
	verifyLocks sync.Map // map[string]*sync.Mutex
}

// EPSSLookup resolves a CVE to its EPSS prediction. *epss.Service implements
// it; tests use a map.
type EPSSLookup interface {
	Lookup(cve string) (epss.Score, bool)
}

// EPSSState reports whether the EPSS feed is on. *epss.Service implements it;
// the fix plan uses it to explain an omitted EPSS multiplier (#29). A lookup
// without it counts as off.
type EPSSState interface {
	Enabled() bool
}

// Option configures a Service.
type Option func(*Service)

// WithEPSS enriches findings and fix-plan steps with EPSS scores. A nil lookup
// leaves every finding without one, which is what the opt-in setting being off
// means.
func WithEPSS(lookup EPSSLookup) Option {
	return func(s *Service) { s.epss = lookup }
}

// WithClock replaces the clock that decides when a decision expires. Tests pin
// it; a nil clock keeps time.Now.
func WithClock(now func() time.Time) Option {
	return func(s *Service) {
		if now != nil {
			s.now = now
		}
	}
}

// NewService validates its dependencies and returns a Service.
func NewService(db *sql.DB, opts ...Option) (*Service, error) {
	if db == nil {
		return nil, errors.New("reports: database is required")
	}
	service := &Service{db: db, now: time.Now}
	for _, opt := range opts {
		opt(service)
	}
	return service, nil
}

// expiryNow is the clock value the queries compare finding_states.expires_at
// with, in the canonical form the store writes.
func (s *Service) expiryNow() string {
	return store.FormatTimestamp(s.now())
}

// SeverityTotals is the open finding count per severity. Its JSON tags shape
// the snapshot export only; the HTTP API sends the generated gen types.
type SeverityTotals struct {
	Critical int `json:"critical"`
	High     int `json:"high"`
	Medium   int `json:"medium"`
	Low      int `json:"low"`
	Unknown  int `json:"unknown"`
}

// TypeTotals is the open finding count per finding type (§5).
type TypeTotals struct {
	Vulnerability int
	Secret        int
	Outdated      int
	Misconfig     int
	License       int
	Malware       int
	SAST          int
}

// AssetRisk is one asset's open finding counts and its risk score
// (critical*1000 + high*100 + medium*10 + low).
type AssetRisk struct {
	AssetID     int64
	DisplayName string
	Kind        string
	Score       int
	Critical    int
	High        int
	Medium      int
	Low         int
}

// TrendScan is one point of an asset's trend: the open critical+high findings
// of one succeeded scan.
type TrendScan struct {
	ScanID           int64
	FinishedAt       *time.Time
	CriticalHighOpen int
}

// AssetTrend is the series of one asset, oldest scan first.
type AssetTrend struct {
	AssetID int64
	Scans   []TrendScan
}

// LastScan is the newest scan of one asset, whatever its status.
type LastScan struct {
	AssetID     int64
	DisplayName string
	ScanID      int64
	Status      string
	FinishedAt  *time.Time
}

// Dashboard is everything GET /api/reports/dashboard returns.
type Dashboard struct {
	TotalsBySeverity SeverityTotals
	TotalsByType     TypeTotals
	TopAssets        []AssetRisk
	Trend            []AssetTrend
	LastScans        []LastScan
}

// Dashboard computes the report aggregates in one pass over the database. The
// queries are independent, so a partially failed read reports an error rather
// than mixing stale and fresh numbers.
func (s *Service) Dashboard(ctx context.Context) (Dashboard, error) {
	queries := sqlcdb.New(s.db)
	now := s.expiryNow()

	severities, err := queries.ReportTotalsBySeverity(ctx, now)
	if err != nil {
		return Dashboard{}, fmt.Errorf("reports: totals by severity: %w", err)
	}
	types, err := queries.ReportTotalsByType(ctx, now)
	if err != nil {
		return Dashboard{}, fmt.Errorf("reports: totals by type: %w", err)
	}
	topAssets, err := queries.ReportTopAssets(ctx, now)
	if err != nil {
		return Dashboard{}, fmt.Errorf("reports: top assets: %w", err)
	}
	trendRows, err := queries.ReportTrendScans(ctx, now)
	if err != nil {
		return Dashboard{}, fmt.Errorf("reports: trend: %w", err)
	}
	lastScanRows, err := queries.ReportLastScans(ctx)
	if err != nil {
		return Dashboard{}, fmt.Errorf("reports: last scans: %w", err)
	}

	dashboard := Dashboard{
		TopAssets: make([]AssetRisk, 0, len(topAssets)),
		Trend:     make([]AssetTrend, 0),
		LastScans: make([]LastScan, 0, len(lastScanRows)),
	}

	for _, row := range severities {
		count := int(row.FindingCount)
		switch row.Severity {
		case string(findings.SeverityCritical):
			dashboard.TotalsBySeverity.Critical = count
		case string(findings.SeverityHigh):
			dashboard.TotalsBySeverity.High = count
		case string(findings.SeverityMedium):
			dashboard.TotalsBySeverity.Medium = count
		case string(findings.SeverityLow):
			dashboard.TotalsBySeverity.Low = count
		case string(findings.SeverityUnknown):
			dashboard.TotalsBySeverity.Unknown = count
		}
	}

	for _, row := range types {
		count := int(row.FindingCount)
		switch findings.Type(row.Type) {
		case findings.TypeVulnerability:
			dashboard.TotalsByType.Vulnerability = count
		case findings.TypeSecret:
			dashboard.TotalsByType.Secret = count
		case findings.TypeOutdated:
			dashboard.TotalsByType.Outdated = count
		case findings.TypeMisconfig:
			dashboard.TotalsByType.Misconfig = count
		case findings.TypeLicense:
			dashboard.TotalsByType.License = count
		case findings.TypeMalware:
			dashboard.TotalsByType.Malware = count
		case findings.TypeSAST:
			dashboard.TotalsByType.SAST = count
		}
	}

	for _, row := range topAssets {
		dashboard.TopAssets = append(dashboard.TopAssets, AssetRisk{
			AssetID:     row.AssetID,
			DisplayName: row.DisplayName,
			Kind:        row.Kind,
			Score:       int(row.Score),
			Critical:    int(row.Critical),
			High:        int(row.High),
			Medium:      int(row.Medium),
			Low:         int(row.Low),
		})
	}

	for _, row := range trendRows {
		if len(dashboard.Trend) == 0 || dashboard.Trend[len(dashboard.Trend)-1].AssetID != row.AssetID {
			dashboard.Trend = append(dashboard.Trend, AssetTrend{AssetID: row.AssetID})
		}
		finishedAt, err := parseTimestamp(row.FinishedAt)
		if err != nil {
			return Dashboard{}, fmt.Errorf("reports: trend scan %d: %w", row.ScanID, err)
		}
		asset := &dashboard.Trend[len(dashboard.Trend)-1]
		asset.Scans = append(asset.Scans, TrendScan{
			ScanID:           row.ScanID,
			FinishedAt:       finishedAt,
			CriticalHighOpen: int(row.CriticalHighOpen),
		})
	}

	for _, row := range lastScanRows {
		finishedAt, err := parseTimestamp(row.FinishedAt)
		if err != nil {
			return Dashboard{}, fmt.Errorf("reports: last scan %d: %w", row.ScanID, err)
		}
		dashboard.LastScans = append(dashboard.LastScans, LastScan{
			AssetID:     row.AssetID,
			DisplayName: row.DisplayName,
			ScanID:      row.ScanID,
			Status:      row.Status,
			FinishedAt:  finishedAt,
		})
	}

	return dashboard, nil
}

// parseTimestamp reads a stored RFC3339 timestamp; a NULL column stays a nil
// time, which the API omits.
func parseTimestamp(value sql.NullString) (*time.Time, error) {
	if !value.Valid || value.String == "" {
		return nil, nil
	}
	parsed, err := time.Parse(time.RFC3339, value.String)
	if err != nil {
		return nil, fmt.Errorf("parse timestamp %q: %w", value.String, err)
	}
	return &parsed, nil
}
