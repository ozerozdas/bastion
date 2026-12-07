package reports

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"strings"
	"sync"
	"time"

	"github.com/ozerozdas/bastion/internal/connections"
	"github.com/ozerozdas/bastion/internal/findings"
	"github.com/ozerozdas/bastion/internal/fixplan"
	"github.com/ozerozdas/bastion/internal/store"
	"github.com/ozerozdas/bastion/internal/store/sqlcdb"
)

// This file verifies a fix plan pull request (#207): it scans the pull
// request's head commit as a branch scan and compares that scan with the
// asset's default-branch scan, so the plan can say how many of the step's
// promised findings the pull request closes — and what it introduces.

var (
	// ErrVerificationUnavailable means the server was built without the scan
	// manager or the GitHub client the verification needs.
	ErrVerificationUnavailable = errors.New("reports: fix plan verification is not configured; start bastion serve with its database")
	// ErrVerificationNoPullRequest means the step has no recorded pull request,
	// so there is no branch to scan.
	ErrVerificationNoPullRequest = errors.New("reports: open the pull request before verifying it")
)

// ScanEnqueuer queues a scan of one explicit commit. *jobs.Manager implements
// it through EnqueueRef.
type ScanEnqueuer interface {
	EnqueueRef(ctx context.Context, assetID int64, trigger, ref string) (int64, error)
}

// WithScanEnqueuer wires the scan manager POST /api/assets/{id}/fix-plan/verify
// queues its branch scan on.
func WithScanEnqueuer(enqueuer ScanEnqueuer) Option {
	return func(s *Service) {
		if enqueuer != nil {
			s.scans = enqueuer
		}
	}
}

// VerificationInput is one POST /api/assets/{id}/fix-plan/verify body. The
// fields select a step of the current plan; the recorded pull request of that
// step is what gets scanned.
type VerificationInput struct {
	Ecosystem string
	Package   string
	Target    string
}

// OpenFixPlanVerification queues a scan of the pull request head of one fix
// plan step and records the findings that step promised to close. The scan is
// a branch scan: it carries ref_override, so it can never become the asset's
// current scan. Everything is recomputed here, so a stale or forged target
// never selects a branch.
func (s *Service) OpenFixPlanVerification(ctx context.Context, assetID int64, in VerificationInput) (fixplan.Verification, error) {
	if s.newGitHub == nil || s.tokens == nil || s.scans == nil {
		return fixplan.Verification{}, ErrVerificationUnavailable
	}
	if assetID <= 0 {
		return fixplan.Verification{}, fmt.Errorf("%w: asset_id must be positive", ErrInvalid)
	}
	ecosystem := strings.ToLower(strings.TrimSpace(in.Ecosystem))
	pkg := strings.TrimSpace(in.Package)
	target := strings.TrimSpace(in.Target)
	if ecosystem == "" || pkg == "" || target == "" {
		return fixplan.Verification{}, fmt.Errorf("%w: ecosystem, package and target are required", ErrInvalid)
	}

	queries := sqlcdb.New(s.db)
	asset, err := queries.GetAsset(ctx, assetID)
	if err != nil {
		if errors.Is(err, sql.ErrNoRows) {
			return fixplan.Verification{}, fmt.Errorf("%w: asset %d", ErrNotFound, assetID)
		}
		return fixplan.Verification{}, fmt.Errorf("reports: look up asset %d: %w", assetID, err)
	}
	if asset.Kind != string(findings.AssetKindRepo) {
		return fixplan.Verification{}, fmt.Errorf("%w: asset %d is a %s, not a repository", ErrPullRequestUnsupported, assetID, asset.Kind)
	}
	if !asset.ConnectionID.Valid {
		return fixplan.Verification{}, fmt.Errorf("%w: asset %d has no GitHub connection", ErrPullRequestUnsupported, assetID)
	}
	kind, err := s.tokens.ConnectionKind(ctx, asset.ConnectionID.Int64)
	if err != nil {
		return fixplan.Verification{}, fmt.Errorf("reports: resolve the connection kind of asset %d: %w", assetID, err)
	}
	if kind != connections.KindGitHub {
		return fixplan.Verification{}, fmt.Errorf("%w: connection %d is %s, not github", ErrPullRequestUnsupported, asset.ConnectionID.Int64, kind)
	}

	// The pull request and its current head are resolved before anything is
	// reused: a verification of a replaced pull request or of an older head
	// commit is stale, and returning it would report the wrong diff.
	record, ok, err := recordedPullRequest(ctx, queries, assetID, ecosystem, pkg, target)
	if err != nil {
		return fixplan.Verification{}, err
	}
	if !ok {
		return fixplan.Verification{}, fmt.Errorf("%w: %s %s to %s", ErrVerificationNoPullRequest, ecosystem, pkg, target)
	}
	owner, name, err := splitRepo(asset.Ref)
	if err != nil {
		return fixplan.Verification{}, err
	}
	token, err := s.tokens.ConnectionToken(ctx, asset.ConnectionID.Int64)
	if err != nil {
		return fixplan.Verification{}, fmt.Errorf("reports: resolve the GitHub token of asset %d: %w", assetID, err)
	}
	client, err := s.newGitHub(token)
	if err != nil {
		return fixplan.Verification{}, fmt.Errorf("%w: %w", connections.ErrUpstream, err)
	}
	headSHA, err := client.ResolveSHA(ctx, owner, name, record.Branch)
	if err != nil {
		return fixplan.Verification{}, fmt.Errorf("%w: resolve %s@%s: %w", connections.ErrUpstream, asset.Ref, record.Branch, err)
	}

	// The check, the queue and the record are one step: without the lock two
	// concurrent requests both see no verification in flight and both queue a
	// scan. bastion runs as a single local process, so an in-process lock is
	// enough.
	lock := s.verificationLock(assetID, ecosystem, pkg, target)
	lock.Lock()
	defer lock.Unlock()

	// A second click while the branch scan is still queued or running returns
	// the verification in flight instead of queueing another scan — but only
	// when it is the same pull request at the same head commit.
	inFlight, ok, err := inFlightVerification(ctx, queries, assetID, ecosystem, pkg, target, record.Number, headSHA)
	if err != nil {
		return fixplan.Verification{}, err
	}
	if ok {
		return inFlight, nil
	}

	// The baseline is the asset's current default-branch scan: the fix plan and
	// the "closes" count must compare against what the asset looks like now.
	base, err := queries.GetLatestSucceededScan(ctx, assetID)
	if err != nil {
		if errors.Is(err, sql.ErrNoRows) {
			return fixplan.Verification{}, fmt.Errorf("%w: asset %d has no succeeded scan to compare with", ErrConflict, assetID)
		}
		return fixplan.Verification{}, fmt.Errorf("reports: latest succeeded scan of asset %d: %w", assetID, err)
	}

	// The step and its promise come from that same base scan, not from a second
	// "latest findings" read: a scan landing between the two reads would
	// otherwise promise findings the diff never compares against.
	rows, err := queries.ListFindingsByScan(ctx, sqlcdb.ListFindingsByScanParams{
		ScanID: base.ID,
		Type:   string(findings.TypeVulnerability),
		Status: FindingStatusOpen,
		Now:    s.expiryNow(),
		Limit:  allRows,
		Offset: 0,
	})
	if err != nil {
		return fixplan.Verification{}, fmt.Errorf("reports: list findings for the verification: %w", err)
	}
	step, ok := matchStep(scanFindingInputs(rows), ecosystem, pkg, target)
	if !ok {
		return fixplan.Verification{}, fmt.Errorf("%w: %s %s to %s is not in the asset's current fix plan", ErrPullRequestStep, ecosystem, pkg, target)
	}
	promised := promisedFingerprints(rows, step.FindingIDs)
	if len(promised) == 0 {
		// The step's findings vanished between reads. Verifying would report a
		// meaningless "closes 0 of 0", so refuse instead of guessing.
		return fixplan.Verification{}, fmt.Errorf("%w: %s %s to %s has no open findings left", ErrPullRequestStep, ecosystem, pkg, target)
	}

	scanID, err := s.scans.EnqueueRef(ctx, assetID, store.ScanTriggerVerify, headSHA)
	if err != nil {
		return fixplan.Verification{}, fmt.Errorf("reports: queue the verification scan of asset %d: %w", assetID, err)
	}

	encoded, err := json.Marshal(promised)
	if err != nil {
		return fixplan.Verification{}, fmt.Errorf("reports: encode promised findings: %w", err)
	}
	if err := queries.UpsertFixPlanVerification(ctx, sqlcdb.UpsertFixPlanVerificationParams{
		AssetID:              assetID,
		Ecosystem:            ecosystem,
		Package:              pkg,
		Target:               target,
		PullNumber:           record.Number,
		HeadSha:              headSHA,
		BaseScanID:           base.ID,
		ScanID:               scanID,
		PromisedFingerprints: string(encoded),
		CreatedAt:            s.now().UTC().Format(time.RFC3339),
	}); err != nil {
		return fixplan.Verification{}, fmt.Errorf("reports: record the verification: %w", err)
	}

	return fixplan.Verification{
		Status:     string(store.ScanStatusQueued),
		ScanID:     scanID,
		BaseScanID: base.ID,
		HeadSHA:    headSHA,
		Promised:   len(promised),
	}, nil
}

// inFlightVerification finds a recorded verification of the step whose branch
// scan is still queued or running. It is what a repeated verify returns, so a
// double click never queues two scans of the same branch. Only the same pull
// request at the same head commit counts: a replaced pull request or a new head
// commit needs a fresh scan of the current head.
func inFlightVerification(ctx context.Context, queries *sqlcdb.Queries, assetID int64, ecosystem, pkg, target string, pullNumber int64, headSHA string) (fixplan.Verification, bool, error) {
	rows, err := queries.ListFixPlanVerifications(ctx, assetID)
	if err != nil {
		return fixplan.Verification{}, false, fmt.Errorf("reports: list fix plan verifications: %w", err)
	}
	key := stepKey(ecosystem, pkg, target)
	for _, row := range rows {
		if stepKey(row.Ecosystem, row.Package, row.Target) != key {
			continue
		}
		if row.PullNumber != pullNumber || row.HeadSha != headSHA {
			continue
		}
		if row.ScanStatus != store.ScanStatusQueued && row.ScanStatus != store.ScanStatusRunning {
			continue
		}
		return fixplan.Verification{
			Status:     row.ScanStatus,
			ScanID:     row.ScanID,
			BaseScanID: row.BaseScanID,
			Partial:    row.ScanPartial,
			HeadSHA:    row.HeadSha,
			Promised:   len(decodeFingerprints(row.PromisedFingerprints)),
		}, true, nil
	}
	return fixplan.Verification{}, false, nil
}

// verificationLock returns the mutex that serializes verifications of one
// asset's step. Entries live for the process lifetime; there is one per asset
// and step, so the map stays as small as the plans the server has served.
func (s *Service) verificationLock(assetID int64, ecosystem, pkg, target string) *sync.Mutex {
	key := fmt.Sprintf("%d/%s", assetID, stepKey(ecosystem, pkg, target))
	lock, _ := s.verifyLocks.LoadOrStore(key, &sync.Mutex{})
	return lock.(*sync.Mutex)
}

// recordedPullRequest finds the pull request recorded for one step, by the same
// key a read matches steps with.
func recordedPullRequest(ctx context.Context, queries *sqlcdb.Queries, assetID int64, ecosystem, pkg, target string) (sqlcdb.FixPlanPullRequest, bool, error) {
	records, err := queries.ListFixPlanPullRequests(ctx, assetID)
	if err != nil {
		return sqlcdb.FixPlanPullRequest{}, false, fmt.Errorf("reports: list fix plan pull requests: %w", err)
	}
	key := stepKey(ecosystem, pkg, target)
	for _, record := range records {
		if stepKey(record.Ecosystem, record.Package, record.Target) == key {
			return record, true, nil
		}
	}
	return sqlcdb.FixPlanPullRequest{}, false, nil
}

// promisedFingerprints is the fingerprint of every finding of the step: what
// the verification asks the branch scan to stop reporting.
func promisedFingerprints(rows []sqlcdb.ListFindingsByScanRow, ids []int64) []string {
	wanted := make(map[int64]struct{}, len(ids))
	for _, id := range ids {
		wanted[id] = struct{}{}
	}
	out := make([]string, 0, len(ids))
	for _, row := range rows {
		if _, ok := wanted[row.ID]; ok && row.Fingerprint != "" {
			out = append(out, row.Fingerprint)
		}
	}
	return out
}

// scanFindingInputs maps one scan's findings to the fix plan's inputs, so the
// step is built from the same rows its promise is read from.
func scanFindingInputs(rows []sqlcdb.ListFindingsByScanRow) []fixplan.Input {
	inputs := make([]fixplan.Input, 0, len(rows))
	for _, row := range rows {
		inputs = append(inputs, fixplan.Input{
			ID:             row.ID,
			Ecosystem:      row.Ecosystem.String,
			PackageName:    row.PackageName.String,
			PackageVersion: row.PackageVersion.String,
			FixedVersion:   row.FixedVersion.String,
			Severity:       findings.Severity(row.Severity),
		})
	}
	return inputs
}

// attachVerifications attaches each step's recorded verification, counting
// what the branch scan closed and introduced once it succeeded (#207). A read
// never fails because of this: a failed diff leaves the status and no counts.
func (s *Service) attachVerifications(ctx context.Context, asset sqlcdb.Asset, plan *fixplan.Plan) {
	if len(plan.Steps) == 0 {
		return
	}
	queries := sqlcdb.New(s.db)
	rows, err := queries.ListFixPlanVerifications(ctx, asset.ID)
	if err != nil {
		slog.Warn("could not read the fix plan verifications", "asset", asset.ID, "error", err)
		return
	}
	if len(rows) == 0 {
		return
	}

	byKey := make(map[string]int, len(plan.Steps))
	for i, step := range plan.Steps {
		byKey[stepKey(step.Ecosystem, step.Package, step.TargetVersion)] = i
	}
	for _, row := range rows {
		index, ok := byKey[stepKey(row.Ecosystem, row.Package, row.Target)]
		if !ok {
			// The step is gone from the plan (its findings closed elsewhere, or
			// the target changed), so the verification can never land again.
			// Drop it, or a re-verify of a later step with the same key would
			// start from a stale row. A scan still queued or running is left
			// alone: it has not settled, and the next read can drop it.
			if row.ScanStatus == store.ScanStatusQueued || row.ScanStatus == store.ScanStatusRunning {
				continue
			}
			if err := queries.DeleteFixPlanVerification(ctx, sqlcdb.DeleteFixPlanVerificationParams{
				AssetID:   asset.ID,
				Ecosystem: row.Ecosystem,
				Package:   row.Package,
				Target:    row.Target,
			}); err != nil {
				slog.Warn("could not delete an orphaned fix plan verification",
					"asset", asset.ID, "ecosystem", row.Ecosystem,
					"package", row.Package, "target", row.Target, "error", err)
			}
			continue
		}
		verification := fixplan.Verification{
			Status:     row.ScanStatus,
			ScanID:     row.ScanID,
			BaseScanID: row.BaseScanID,
			Partial:    row.ScanPartial,
			HeadSHA:    row.HeadSha,
		}
		promised := decodeFingerprints(row.PromisedFingerprints)
		verification.Promised = len(promised)
		if row.ScanStatus == store.ScanStatusSucceeded {
			s.countVerification(ctx, row, promised, &verification)
		}
		plan.Steps[index].Verification = &verification
	}
}

// countVerification fills Closed and Introduced from the branch scan's diff
// against its base scan.
func (s *Service) countVerification(ctx context.Context, row sqlcdb.ListFixPlanVerificationsRow, promised []string, verification *fixplan.Verification) {
	diff, err := s.ScanDiff(ctx, row.ScanID, row.BaseScanID)
	if err != nil {
		slog.Warn("could not diff a fix plan verification",
			"scan", row.ScanID, "base", row.BaseScanID, "error", err)
		return
	}
	wanted := make(map[string]struct{}, len(promised))
	for _, fingerprint := range promised {
		wanted[fingerprint] = struct{}{}
	}
	for _, fixed := range diff.Fixed {
		if _, ok := wanted[fixed.Fingerprint]; ok {
			verification.Closed++
		}
	}
	// Introduced uses the promise's scope: vulnerabilities only. An outdated
	// finding fingerprints the package version, so every upgrade would
	// otherwise report the bumped package as a new finding.
	verification.IntroducedFindingIDs = make([]int64, 0, len(diff.New))
	for _, finding := range diff.New {
		if finding.Type != string(findings.TypeVulnerability) {
			continue
		}
		verification.IntroducedFindingIDs = append(verification.IntroducedFindingIDs, finding.ID)
	}
	verification.Introduced = len(verification.IntroducedFindingIDs)
}

// decodeFingerprints reads the stored promise. A value that cannot be decoded
// counts as no promise rather than failing the plan read.
func decodeFingerprints(encoded string) []string {
	var out []string
	if err := json.Unmarshal([]byte(encoded), &out); err != nil {
		return nil
	}
	return out
}
