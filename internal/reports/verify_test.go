package reports_test

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"sync"
	"testing"
	"time"

	"github.com/ozerozdas/bastion/internal/connections"
	"github.com/ozerozdas/bastion/internal/connections/github"
	"github.com/ozerozdas/bastion/internal/findings"
	"github.com/ozerozdas/bastion/internal/fixplan"
	"github.com/ozerozdas/bastion/internal/reports"
	"github.com/ozerozdas/bastion/internal/store"
	"github.com/ozerozdas/bastion/internal/store/sqlcdb"
)

// namedFinding builds a fixable finding and recomputes its fingerprint after
// the package fields are set, so the same advisory matches across scans.
func namedFinding(assetID int64, ruleID, pkg, installed, fixed string, severity findings.Severity) findings.Finding {
	finding := fixableFinding(assetID, ruleID, pkg, installed, fixed, severity)
	finding.Fingerprint = findings.Fingerprint(assetID, finding)
	return finding
}

// seedGitHubAsset seeds a repo asset linked to a GitHub connection, the shape a
// pull request and a verification need.
func seedGitHubAsset(t *testing.T, db *sql.DB, ref string) findings.Asset {
	t.Helper()

	ctx := context.Background()
	asset := seedAsset(t, db, findings.AssetKindRepo, ref, ref)
	conn, err := sqlcdb.New(db).CreateConnection(ctx, sqlcdb.CreateConnectionParams{
		Kind: connections.KindGitHub,
		Name: ref,
	})
	if err != nil {
		t.Fatalf("CreateConnection(%q): %v", ref, err)
	}
	if _, err := db.ExecContext(ctx, "UPDATE assets SET connection_id = ? WHERE id = ?", conn.ID, asset.ID); err != nil {
		t.Fatalf("link asset %d to connection %d: %v", asset.ID, conn.ID, err)
	}
	return asset
}

// recordPullRequest stores the pull request a fix plan step has.
func recordPullRequest(t *testing.T, db *sql.DB, assetID int64, ecosystem, pkg, target, branch string) {
	t.Helper()

	recordPullRequestNumber(t, db, assetID, ecosystem, pkg, target, branch, 7)
}

// recordPullRequestNumber stores a pull request with an explicit number, so a
// test can replace one pull request with another.
func recordPullRequestNumber(t *testing.T, db *sql.DB, assetID int64, ecosystem, pkg, target, branch string, number int64) {
	t.Helper()

	err := sqlcdb.New(db).UpsertFixPlanPullRequest(context.Background(), sqlcdb.UpsertFixPlanPullRequestParams{
		AssetID:   assetID,
		Ecosystem: ecosystem,
		Package:   pkg,
		Target:    target,
		Branch:    branch,
		Number:    number,
		Url:       fmt.Sprintf("https://github.com/acme/app/pull/%d", number),
		Manifest:  "package.json",
		CreatedAt: at(9).UTC().Format(time.RFC3339),
	})
	if err != nil {
		t.Fatalf("UpsertFixPlanPullRequest: %v", err)
	}
}

// fakeScanEnqueuer records the queued branch scan and creates its row, so the
// verification read can join it. The counter is locked because the
// concurrency test calls it from several goroutines.
type fakeScanEnqueuer struct {
	db      *sql.DB
	mu      sync.Mutex
	calls   int
	assetID int64
	trigger string
	ref     string
}

func (f *fakeScanEnqueuer) EnqueueRef(ctx context.Context, assetID int64, trigger, ref string) (int64, error) {
	f.mu.Lock()
	f.calls++
	f.assetID, f.trigger, f.ref = assetID, trigger, ref
	f.mu.Unlock()
	scan, err := sqlcdb.New(f.db).CreateScan(ctx, sqlcdb.CreateScanParams{
		AssetID:     assetID,
		Status:      "queued",
		Trigger:     trigger,
		RefOverride: sql.NullString{String: ref, Valid: ref != ""},
	})
	if err != nil {
		return 0, err
	}
	return scan.ID, nil
}

// callCount is the number of scans the enqueuer was asked to queue.
func (f *fakeScanEnqueuer) callCount() int {
	f.mu.Lock()
	defer f.mu.Unlock()
	return f.calls
}

// fakeTokenSource answers for a GitHub connection.
type fakeTokenSource struct{ kind string }

func (f fakeTokenSource) ConnectionToken(context.Context, int64) (string, error) {
	return "token", nil
}

func (f fakeTokenSource) ConnectionKind(context.Context, int64) (string, error) {
	return f.kind, nil
}

// fakePullRequestClient resolves one branch. Every other call the verification
// does not make fails loudly.
type fakePullRequestClient struct {
	mu   sync.Mutex
	sha  string
	refs []string
}

func (f *fakePullRequestClient) ResolveSHA(_ context.Context, _, _, ref string) (string, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.refs = append(f.refs, ref)
	return f.sha, nil
}

// setSHA moves the branch head, as a push to the pull request would.
func (f *fakePullRequestClient) setSHA(sha string) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.sha = sha
}

// resolvedRefs is the list of branches the client was asked about.
func (f *fakePullRequestClient) resolvedRefs() []string {
	f.mu.Lock()
	defer f.mu.Unlock()
	return append([]string(nil), f.refs...)
}

func (f *fakePullRequestClient) Repo(context.Context, string, string) (github.Repo, error) {
	return github.Repo{}, errUnexpectedCall
}

func (f *fakePullRequestClient) RefSHA(context.Context, string, string, string) (string, bool, error) {
	return "", false, errUnexpectedCall
}

func (f *fakePullRequestClient) File(context.Context, string, string, string, string) (github.File, error) {
	return github.File{}, errUnexpectedCall
}

func (f *fakePullRequestClient) CreateRef(context.Context, string, string, string, string) error {
	return errUnexpectedCall
}

func (f *fakePullRequestClient) DeleteRef(context.Context, string, string, string) error {
	return errUnexpectedCall
}

func (f *fakePullRequestClient) PullRequest(context.Context, string, string, int) (github.PullRequest, error) {
	return github.PullRequest{}, errUnexpectedCall
}

func (f *fakePullRequestClient) PutFile(context.Context, github.PutFileInput) (github.File, error) {
	return github.File{}, errUnexpectedCall
}

func (f *fakePullRequestClient) CreatePullRequest(context.Context, github.PullRequestInput) (github.PullRequest, error) {
	return github.PullRequest{}, errUnexpectedCall
}

func (f *fakePullRequestClient) PullRequestsForHead(context.Context, string, string, string) ([]github.PullRequest, error) {
	return nil, errUnexpectedCall
}

var errUnexpectedCall = errors.New("fake pull request client: unexpected call")

// TestOpenFixPlanVerificationEnqueuesBranchScan proves the verify endpoint
// resolves the recorded pull request's branch, queues a verify scan of its head
// commit and records the step's promise.
func TestOpenFixPlanVerificationEnqueuesBranchScan(t *testing.T) {
	ctx := context.Background()
	db := openTestDB(t)
	asset := seedGitHubAsset(t, db, "acme/app")

	lodash := namedFinding(asset.ID, "CVE-2026-0001", "lodash", "4.17.0", "4.17.21", findings.SeverityCritical)
	seedScan(t, db, asset.ID, store.ScanStatusSucceeded, at(10), lodash)
	recordPullRequest(t, db, asset.ID, "npm", "lodash", "4.17.21", "bastion/bump-lodash-4.17.21")

	enqueuer := &fakeScanEnqueuer{db: db}
	client := &fakePullRequestClient{sha: "head-sha"}
	service, err := reports.NewService(db,
		reports.WithGitHub(func(string) (reports.PullRequestClient, error) { return client, nil }, fakeTokenSource{kind: connections.KindGitHub}),
		reports.WithScanEnqueuer(enqueuer),
	)
	if err != nil {
		t.Fatalf("NewService: %v", err)
	}

	verification, err := service.OpenFixPlanVerification(ctx, asset.ID, reports.VerificationInput{
		Ecosystem: "npm",
		Package:   "lodash",
		Target:    "4.17.21",
	})
	if err != nil {
		t.Fatalf("OpenFixPlanVerification: %v", err)
	}

	if refs := client.resolvedRefs(); len(refs) != 1 || refs[0] != "bastion/bump-lodash-4.17.21" {
		t.Errorf("resolved refs = %v, want the recorded branch", refs)
	}
	if got := enqueuer.callCount(); got != 1 {
		t.Fatalf("EnqueueRef calls = %d, want 1", got)
	}
	if enqueuer.assetID != asset.ID {
		t.Errorf("enqueued asset = %d, want %d", enqueuer.assetID, asset.ID)
	}
	if enqueuer.trigger != store.ScanTriggerVerify {
		t.Errorf("enqueued trigger = %q, want %q", enqueuer.trigger, store.ScanTriggerVerify)
	}
	if enqueuer.ref != "head-sha" {
		t.Errorf("enqueued ref = %q, want head-sha", enqueuer.ref)
	}
	if verification.Status != store.ScanStatusQueued || verification.HeadSHA != "head-sha" || verification.Promised != 1 {
		t.Errorf("verification = %+v, want queued at head-sha with one promised finding", verification)
	}

	records, err := sqlcdb.New(db).ListFixPlanVerifications(ctx, asset.ID)
	if err != nil {
		t.Fatalf("ListFixPlanVerifications: %v", err)
	}
	if len(records) != 1 {
		t.Fatalf("recorded verifications = %d, want 1", len(records))
	}
	record := records[0]
	if record.ScanID != verification.ScanID {
		t.Errorf("recorded scan = %d, want %d", record.ScanID, verification.ScanID)
	}
	if record.PullNumber != 7 || record.HeadSha != "head-sha" {
		t.Errorf("record = %+v, want pull 7 at head-sha", record)
	}
	var promised []string
	if err := json.Unmarshal([]byte(record.PromisedFingerprints), &promised); err != nil {
		t.Fatalf("decode promised fingerprints: %v", err)
	}
	if len(promised) != 1 || promised[0] != lodash.Fingerprint {
		t.Errorf("promised = %v, want [%s]", promised, lodash.Fingerprint)
	}
}

// TestOpenFixPlanVerificationPromisesBaseScan proves the step and its promise
// come from the recorded base scan: an older scan's findings are never
// promised, so the "closed" count compares against the same scan.
func TestOpenFixPlanVerificationPromisesBaseScan(t *testing.T) {
	ctx := context.Background()
	db := openTestDB(t)
	asset := seedGitHubAsset(t, db, "acme/app")

	older := namedFinding(asset.ID, "CVE-2026-0001", "lodash", "4.17.0", "4.17.21", findings.SeverityCritical)
	seedScan(t, db, asset.ID, store.ScanStatusSucceeded, at(9), older)
	baseLodash := namedFinding(asset.ID, "CVE-2026-0001", "lodash", "4.17.1", "4.17.21", findings.SeverityCritical)
	baseID := seedScan(t, db, asset.ID, store.ScanStatusSucceeded, at(10), baseLodash)
	recordPullRequest(t, db, asset.ID, "npm", "lodash", "4.17.21", "bastion/bump-lodash-4.17.21")

	enqueuer := &fakeScanEnqueuer{db: db}
	service, err := reports.NewService(db,
		reports.WithGitHub(func(string) (reports.PullRequestClient, error) { return &fakePullRequestClient{sha: "head-sha"}, nil }, fakeTokenSource{kind: connections.KindGitHub}),
		reports.WithScanEnqueuer(enqueuer),
	)
	if err != nil {
		t.Fatalf("NewService: %v", err)
	}

	if _, err := service.OpenFixPlanVerification(ctx, asset.ID, reports.VerificationInput{
		Ecosystem: "npm",
		Package:   "lodash",
		Target:    "4.17.21",
	}); err != nil {
		t.Fatalf("OpenFixPlanVerification: %v", err)
	}

	records, err := sqlcdb.New(db).ListFixPlanVerifications(ctx, asset.ID)
	if err != nil {
		t.Fatalf("ListFixPlanVerifications: %v", err)
	}
	if len(records) != 1 {
		t.Fatalf("recorded verifications = %d, want 1", len(records))
	}
	if records[0].BaseScanID != baseID {
		t.Errorf("base scan = %d, want %d", records[0].BaseScanID, baseID)
	}
	var promised []string
	if err := json.Unmarshal([]byte(records[0].PromisedFingerprints), &promised); err != nil {
		t.Fatalf("decode promised fingerprints: %v", err)
	}
	if len(promised) != 1 || promised[0] != baseLodash.Fingerprint {
		t.Errorf("promised = %v, want the base scan's finding %s", promised, baseLodash.Fingerprint)
	}
}

// TestOpenFixPlanVerificationReusesInFlight proves a second verify of the same
// step while its scan is queued returns the recorded verification instead of
// queueing another scan.
func TestOpenFixPlanVerificationReusesInFlight(t *testing.T) {
	ctx := context.Background()
	db := openTestDB(t)
	asset := seedGitHubAsset(t, db, "acme/app")

	lodash := namedFinding(asset.ID, "CVE-2026-0001", "lodash", "4.17.0", "4.17.21", findings.SeverityCritical)
	seedScan(t, db, asset.ID, store.ScanStatusSucceeded, at(10), lodash)
	recordPullRequest(t, db, asset.ID, "npm", "lodash", "4.17.21", "bastion/bump-lodash-4.17.21")

	enqueuer := &fakeScanEnqueuer{db: db}
	service, err := reports.NewService(db,
		reports.WithGitHub(func(string) (reports.PullRequestClient, error) { return &fakePullRequestClient{sha: "head-sha"}, nil }, fakeTokenSource{kind: connections.KindGitHub}),
		reports.WithScanEnqueuer(enqueuer),
	)
	if err != nil {
		t.Fatalf("NewService: %v", err)
	}
	in := reports.VerificationInput{Ecosystem: "npm", Package: "lodash", Target: "4.17.21"}

	first, err := service.OpenFixPlanVerification(ctx, asset.ID, in)
	if err != nil {
		t.Fatalf("first OpenFixPlanVerification: %v", err)
	}
	second, err := service.OpenFixPlanVerification(ctx, asset.ID, in)
	if err != nil {
		t.Fatalf("second OpenFixPlanVerification: %v", err)
	}

	if got := enqueuer.callCount(); got != 1 {
		t.Errorf("EnqueueRef calls = %d, want 1", got)
	}
	if second.ScanID != first.ScanID || second.Status != store.ScanStatusQueued {
		t.Errorf("second verification = %+v, want the queued scan %d", second, first.ScanID)
	}
	if second.Promised != 1 {
		t.Errorf("second promised = %d, want 1", second.Promised)
	}
}

// TestOpenFixPlanVerificationReplacesStalePullRequest proves a verification of
// a pull request that has since been replaced is not reused: the step gets a
// scan of the current pull request's head instead.
func TestOpenFixPlanVerificationReplacesStalePullRequest(t *testing.T) {
	ctx := context.Background()
	db := openTestDB(t)
	asset := seedGitHubAsset(t, db, "acme/app")

	lodash := namedFinding(asset.ID, "CVE-2026-0001", "lodash", "4.17.0", "4.17.21", findings.SeverityCritical)
	seedScan(t, db, asset.ID, store.ScanStatusSucceeded, at(10), lodash)
	recordPullRequestNumber(t, db, asset.ID, "npm", "lodash", "4.17.21", "bastion/bump-lodash-4.17.21", 7)

	enqueuer := &fakeScanEnqueuer{db: db}
	service, err := reports.NewService(db,
		reports.WithGitHub(func(string) (reports.PullRequestClient, error) { return &fakePullRequestClient{sha: "head-sha"}, nil }, fakeTokenSource{kind: connections.KindGitHub}),
		reports.WithScanEnqueuer(enqueuer),
	)
	if err != nil {
		t.Fatalf("NewService: %v", err)
	}
	in := reports.VerificationInput{Ecosystem: "npm", Package: "lodash", Target: "4.17.21"}

	first, err := service.OpenFixPlanVerification(ctx, asset.ID, in)
	if err != nil {
		t.Fatalf("first OpenFixPlanVerification: %v", err)
	}
	// The step now points at a replacement pull request on the same branch.
	recordPullRequestNumber(t, db, asset.ID, "npm", "lodash", "4.17.21", "bastion/bump-lodash-4.17.21", 8)

	second, err := service.OpenFixPlanVerification(ctx, asset.ID, in)
	if err != nil {
		t.Fatalf("second OpenFixPlanVerification: %v", err)
	}
	if got := enqueuer.callCount(); got != 2 {
		t.Fatalf("EnqueueRef calls = %d, want a fresh scan for the replaced pull request", got)
	}
	if second.ScanID == first.ScanID {
		t.Errorf("scan = %d, want a new scan after the pull request was replaced", second.ScanID)
	}

	records, err := sqlcdb.New(db).ListFixPlanVerifications(ctx, asset.ID)
	if err != nil {
		t.Fatalf("ListFixPlanVerifications: %v", err)
	}
	if len(records) != 1 || records[0].PullNumber != 8 {
		t.Errorf("recorded = %+v, want one verification of pull request 8", records)
	}
}

// TestOpenFixPlanVerificationReplacesStaleHead proves a verification is only
// reused at the same head commit: after a push to the pull request, verifying
// again queues a scan of the new head instead of returning the old one.
func TestOpenFixPlanVerificationReplacesStaleHead(t *testing.T) {
	ctx := context.Background()
	db := openTestDB(t)
	asset := seedGitHubAsset(t, db, "acme/app")

	lodash := namedFinding(asset.ID, "CVE-2026-0001", "lodash", "4.17.0", "4.17.21", findings.SeverityCritical)
	seedScan(t, db, asset.ID, store.ScanStatusSucceeded, at(10), lodash)
	recordPullRequest(t, db, asset.ID, "npm", "lodash", "4.17.21", "bastion/bump-lodash-4.17.21")

	enqueuer := &fakeScanEnqueuer{db: db}
	client := &fakePullRequestClient{sha: "head-sha"}
	service, err := reports.NewService(db,
		reports.WithGitHub(func(string) (reports.PullRequestClient, error) { return client, nil }, fakeTokenSource{kind: connections.KindGitHub}),
		reports.WithScanEnqueuer(enqueuer),
	)
	if err != nil {
		t.Fatalf("NewService: %v", err)
	}
	in := reports.VerificationInput{Ecosystem: "npm", Package: "lodash", Target: "4.17.21"}

	first, err := service.OpenFixPlanVerification(ctx, asset.ID, in)
	if err != nil {
		t.Fatalf("first OpenFixPlanVerification: %v", err)
	}
	client.setSHA("head-sha-2")

	second, err := service.OpenFixPlanVerification(ctx, asset.ID, in)
	if err != nil {
		t.Fatalf("second OpenFixPlanVerification: %v", err)
	}
	if got := enqueuer.callCount(); got != 2 {
		t.Fatalf("EnqueueRef calls = %d, want a fresh scan for the new head", got)
	}
	if second.ScanID == first.ScanID || second.HeadSHA != "head-sha-2" {
		t.Errorf("second verification = %+v, want a new scan at head-sha-2", second)
	}
	if enqueuer.ref != "head-sha-2" {
		t.Errorf("enqueued ref = %q, want head-sha-2", enqueuer.ref)
	}
}

// TestOpenFixPlanVerificationConcurrentClicks proves two concurrent verifies of
// the same step queue only one scan: the check, the queue and the record are
// one critical section.
func TestOpenFixPlanVerificationConcurrentClicks(t *testing.T) {
	ctx := context.Background()
	db := openTestDB(t)
	asset := seedGitHubAsset(t, db, "acme/app")

	lodash := namedFinding(asset.ID, "CVE-2026-0001", "lodash", "4.17.0", "4.17.21", findings.SeverityCritical)
	seedScan(t, db, asset.ID, store.ScanStatusSucceeded, at(10), lodash)
	recordPullRequest(t, db, asset.ID, "npm", "lodash", "4.17.21", "bastion/bump-lodash-4.17.21")

	enqueuer := &fakeScanEnqueuer{db: db}
	client := &fakePullRequestClient{sha: "head-sha"}
	service, err := reports.NewService(db,
		reports.WithGitHub(func(string) (reports.PullRequestClient, error) { return client, nil }, fakeTokenSource{kind: connections.KindGitHub}),
		reports.WithScanEnqueuer(enqueuer),
	)
	if err != nil {
		t.Fatalf("NewService: %v", err)
	}
	in := reports.VerificationInput{Ecosystem: "npm", Package: "lodash", Target: "4.17.21"}

	var wg sync.WaitGroup
	errs := make(chan error, 2)
	for range 2 {
		wg.Add(1)
		go func() {
			defer wg.Done()
			if _, err := service.OpenFixPlanVerification(ctx, asset.ID, in); err != nil {
				errs <- err
			}
		}()
	}
	wg.Wait()
	close(errs)
	for err := range errs {
		t.Errorf("OpenFixPlanVerification: %v", err)
	}

	if got := enqueuer.callCount(); got != 1 {
		t.Errorf("EnqueueRef calls = %d, want one scan for two concurrent clicks", got)
	}
}

// TestOpenFixPlanVerificationNeedsPullRequest proves a step without a recorded
// pull request is refused instead of scanning an unknown branch.
func TestOpenFixPlanVerificationNeedsPullRequest(t *testing.T) {
	ctx := context.Background()
	db := openTestDB(t)
	asset := seedGitHubAsset(t, db, "acme/app")

	lodash := namedFinding(asset.ID, "CVE-2026-0001", "lodash", "4.17.0", "4.17.21", findings.SeverityCritical)
	seedScan(t, db, asset.ID, store.ScanStatusSucceeded, at(10), lodash)

	enqueuer := &fakeScanEnqueuer{db: db}
	service, err := reports.NewService(db,
		reports.WithGitHub(func(string) (reports.PullRequestClient, error) { return &fakePullRequestClient{sha: "head-sha"}, nil }, fakeTokenSource{kind: connections.KindGitHub}),
		reports.WithScanEnqueuer(enqueuer),
	)
	if err != nil {
		t.Fatalf("NewService: %v", err)
	}

	_, err = service.OpenFixPlanVerification(ctx, asset.ID, reports.VerificationInput{
		Ecosystem: "npm",
		Package:   "lodash",
		Target:    "4.17.21",
	})
	if !errors.Is(err, reports.ErrVerificationNoPullRequest) {
		t.Fatalf("error = %v, want ErrVerificationNoPullRequest", err)
	}
	if got := enqueuer.callCount(); got != 0 {
		t.Errorf("EnqueueRef calls = %d, want 0", got)
	}
}

// TestFixPlanReadsVerificationCounts proves a plan read attaches the step's
// verification and counts what the succeeded branch scan closed and introduced
// against its base scan.
func TestFixPlanReadsVerificationCounts(t *testing.T) {
	ctx := context.Background()
	db := openTestDB(t)
	asset := seedAsset(t, db, findings.AssetKindRepo, "acme/app", "acme/app")

	lodash := namedFinding(asset.ID, "CVE-2026-0001", "lodash", "4.17.0", "4.17.21", findings.SeverityCritical)
	minimist := namedFinding(asset.ID, "CVE-2026-0002", "minimist", "1.2.5", "1.2.8", findings.SeverityHigh)
	baseScanID := seedScan(t, db, asset.ID, store.ScanStatusSucceeded, at(10), lodash, minimist)

	// The branch scan drops lodash (the promise), keeps minimist and introduces
	// express.
	express := namedFinding(asset.ID, "CVE-2026-0003", "express", "4.17.0", "4.19.2", findings.SeverityMedium)
	// The bumped package shows up as a new outdated finding (its fingerprint
	// carries the version); it is not an introduced vulnerability.
	bumped := fixableFinding(asset.ID, "outdated", "lodash", "4.17.21", "4.17.22", findings.SeverityLow)
	bumped.Type = findings.TypeOutdated
	bumped.Fingerprint = findings.Fingerprint(asset.ID, bumped)
	branchScan, err := sqlcdb.New(db).CreateScan(ctx, sqlcdb.CreateScanParams{
		AssetID:     asset.ID,
		Status:      "queued",
		Trigger:     store.ScanTriggerVerify,
		RefOverride: sql.NullString{String: "head-sha", Valid: true},
	})
	if err != nil {
		t.Fatalf("CreateScan: %v", err)
	}
	if err := store.SaveScanResult(ctx, db, branchScan.ID, store.ScanResult{
		Status:     store.ScanStatusSucceeded,
		FinishedAt: at(12),
		Findings:   []findings.Finding{minimist, express, bumped},
	}); err != nil {
		t.Fatalf("SaveScanResult: %v", err)
	}

	encoded, err := json.Marshal([]string{lodash.Fingerprint})
	if err != nil {
		t.Fatalf("encode promised: %v", err)
	}
	if err := sqlcdb.New(db).UpsertFixPlanVerification(ctx, sqlcdb.UpsertFixPlanVerificationParams{
		AssetID:              asset.ID,
		Ecosystem:            "npm",
		Package:              "lodash",
		Target:               "4.17.21",
		PullNumber:           7,
		HeadSha:              "head-sha",
		BaseScanID:           baseScanID,
		ScanID:               branchScan.ID,
		PromisedFingerprints: string(encoded),
		CreatedAt:            at(11).UTC().Format(time.RFC3339),
	}); err != nil {
		t.Fatalf("UpsertFixPlanVerification: %v", err)
	}

	service, err := reports.NewService(db)
	if err != nil {
		t.Fatalf("NewService: %v", err)
	}
	plan, err := service.FixPlan(ctx, asset.ID)
	if err != nil {
		t.Fatalf("FixPlan: %v", err)
	}

	verified := stepFor(t, plan, "lodash")
	verification := verified.Verification
	if verification == nil {
		t.Fatalf("lodash step has no verification")
	}
	if verification.Status != store.ScanStatusSucceeded {
		t.Errorf("status = %q, want succeeded", verification.Status)
	}
	if verification.Promised != 1 || verification.Closed != 1 {
		t.Errorf("promised/closed = %d/%d, want 1/1", verification.Promised, verification.Closed)
	}
	if verification.Introduced != 1 || len(verification.IntroducedFindingIDs) != 1 {
		t.Errorf("introduced = %d (ids %v), want only the express vulnerability", verification.Introduced, verification.IntroducedFindingIDs)
	}
	if verification.HeadSHA != "head-sha" || verification.ScanID != branchScan.ID {
		t.Errorf("verification = %+v, want branch scan %d at head-sha", verification, branchScan.ID)
	}
	if verification.BaseScanID != baseScanID {
		t.Errorf("base scan = %d, want %d", verification.BaseScanID, baseScanID)
	}

	if other := stepFor(t, plan, "minimist"); other.Verification != nil {
		t.Errorf("minimist verification = %+v, want nil", other.Verification)
	}
	if verification.Partial {
		t.Error("partial = true, want false when every scanner succeeded")
	}
}

// TestFixPlanFlagsPartialVerification proves a branch scan whose scanner failed
// still counts, but is flagged so the plan can say the closed count may be
// overstated.
func TestFixPlanFlagsPartialVerification(t *testing.T) {
	ctx := context.Background()
	db := openTestDB(t)
	asset := seedAsset(t, db, findings.AssetKindRepo, "acme/app", "acme/app")

	lodash := namedFinding(asset.ID, "CVE-2026-0001", "lodash", "4.17.0", "4.17.21", findings.SeverityCritical)
	baseScanID := seedScan(t, db, asset.ID, store.ScanStatusSucceeded, at(10), lodash)

	// The branch scan drops the promised finding, but one of its scanners
	// failed: the scan still succeeds, and the count is not trustworthy.
	branchScan, err := sqlcdb.New(db).CreateScan(ctx, sqlcdb.CreateScanParams{
		AssetID:     asset.ID,
		Status:      "queued",
		Trigger:     store.ScanTriggerVerify,
		RefOverride: sql.NullString{String: "head-sha", Valid: true},
	})
	if err != nil {
		t.Fatalf("CreateScan: %v", err)
	}
	if err := store.SaveScanResult(ctx, db, branchScan.ID, store.ScanResult{
		Status:     store.ScanStatusSucceeded,
		FinishedAt: at(12),
		ScannerRuns: []store.ScannerRun{
			{Scanner: "trivy", Status: "succeeded"},
			{Scanner: "gitleaks", Status: "failed", Error: "timeout"},
		},
	}); err != nil {
		t.Fatalf("SaveScanResult: %v", err)
	}

	encoded, err := json.Marshal([]string{lodash.Fingerprint})
	if err != nil {
		t.Fatalf("encode promised: %v", err)
	}
	if err := sqlcdb.New(db).UpsertFixPlanVerification(ctx, sqlcdb.UpsertFixPlanVerificationParams{
		AssetID:              asset.ID,
		Ecosystem:            "npm",
		Package:              "lodash",
		Target:               "4.17.21",
		PullNumber:           7,
		HeadSha:              "head-sha",
		BaseScanID:           baseScanID,
		ScanID:               branchScan.ID,
		PromisedFingerprints: string(encoded),
		CreatedAt:            at(11).UTC().Format(time.RFC3339),
	}); err != nil {
		t.Fatalf("UpsertFixPlanVerification: %v", err)
	}

	service, err := reports.NewService(db)
	if err != nil {
		t.Fatalf("NewService: %v", err)
	}
	plan, err := service.FixPlan(ctx, asset.ID)
	if err != nil {
		t.Fatalf("FixPlan: %v", err)
	}

	verification := stepFor(t, plan, "lodash").Verification
	if verification == nil {
		t.Fatal("lodash step has no verification")
	}
	if !verification.Partial {
		t.Error("partial = false, want true when a scanner failed")
	}
	if verification.Closed != 1 {
		t.Errorf("closed = %d, want 1", verification.Closed)
	}
}

// TestFixPlanDropsOrphanedVerification proves a stored verification whose step
// is no longer in the plan is deleted on read, so it cannot shadow a later step.
func TestFixPlanDropsOrphanedVerification(t *testing.T) {
	ctx := context.Background()
	db := openTestDB(t)
	asset := seedAsset(t, db, findings.AssetKindRepo, "acme/app", "acme/app")

	lodash := namedFinding(asset.ID, "CVE-2026-0001", "lodash", "4.17.0", "4.17.21", findings.SeverityCritical)
	baseID := seedScan(t, db, asset.ID, store.ScanStatusSucceeded, at(10), lodash)

	branchScan, err := sqlcdb.New(db).CreateScan(ctx, sqlcdb.CreateScanParams{
		AssetID:     asset.ID,
		Status:      store.ScanStatusFailed,
		Trigger:     store.ScanTriggerVerify,
		RefOverride: sql.NullString{String: "head-sha", Valid: true},
	})
	if err != nil {
		t.Fatalf("CreateScan: %v", err)
	}
	// A verification for a package the plan no longer lists.
	if err := sqlcdb.New(db).UpsertFixPlanVerification(ctx, sqlcdb.UpsertFixPlanVerificationParams{
		AssetID:              asset.ID,
		Ecosystem:            "npm",
		Package:              "gone",
		Target:               "1.0.0",
		PullNumber:           7,
		HeadSha:              "head-sha",
		BaseScanID:           baseID,
		ScanID:               branchScan.ID,
		PromisedFingerprints: "[]",
		CreatedAt:            at(11).UTC().Format(time.RFC3339),
	}); err != nil {
		t.Fatalf("UpsertFixPlanVerification: %v", err)
	}

	service, err := reports.NewService(db)
	if err != nil {
		t.Fatalf("NewService: %v", err)
	}
	if _, err := service.FixPlan(ctx, asset.ID); err != nil {
		t.Fatalf("FixPlan: %v", err)
	}

	records, err := sqlcdb.New(db).ListFixPlanVerifications(ctx, asset.ID)
	if err != nil {
		t.Fatalf("ListFixPlanVerifications: %v", err)
	}
	if len(records) != 0 {
		t.Errorf("recorded verifications = %+v, want the orphaned one deleted", records)
	}
}

// TestFixPlanKeepsInFlightOrphanedVerification proves a stored verification
// whose step left the plan is kept while its scan is still queued or running:
// the read deletes it only once the scan has settled.
func TestFixPlanKeepsInFlightOrphanedVerification(t *testing.T) {
	ctx := context.Background()
	db := openTestDB(t)
	asset := seedAsset(t, db, findings.AssetKindRepo, "acme/app", "acme/app")

	lodash := namedFinding(asset.ID, "CVE-2026-0001", "lodash", "4.17.0", "4.17.21", findings.SeverityCritical)
	baseID := seedScan(t, db, asset.ID, store.ScanStatusSucceeded, at(10), lodash)

	branchScan, err := sqlcdb.New(db).CreateScan(ctx, sqlcdb.CreateScanParams{
		AssetID:     asset.ID,
		Status:      store.ScanStatusRunning,
		Trigger:     store.ScanTriggerVerify,
		RefOverride: sql.NullString{String: "head-sha", Valid: true},
	})
	if err != nil {
		t.Fatalf("CreateScan: %v", err)
	}
	if err := sqlcdb.New(db).UpsertFixPlanVerification(ctx, sqlcdb.UpsertFixPlanVerificationParams{
		AssetID:              asset.ID,
		Ecosystem:            "npm",
		Package:              "gone",
		Target:               "1.0.0",
		PullNumber:           7,
		HeadSha:              "head-sha",
		BaseScanID:           baseID,
		ScanID:               branchScan.ID,
		PromisedFingerprints: "[]",
		CreatedAt:            at(11).UTC().Format(time.RFC3339),
	}); err != nil {
		t.Fatalf("UpsertFixPlanVerification: %v", err)
	}

	service, err := reports.NewService(db)
	if err != nil {
		t.Fatalf("NewService: %v", err)
	}
	if _, err := service.FixPlan(ctx, asset.ID); err != nil {
		t.Fatalf("FixPlan: %v", err)
	}

	records, err := sqlcdb.New(db).ListFixPlanVerifications(ctx, asset.ID)
	if err != nil {
		t.Fatalf("ListFixPlanVerifications: %v", err)
	}
	if len(records) != 1 {
		t.Errorf("recorded verifications = %+v, want the in-flight one kept", records)
	}
}

// stepFor returns the plan step of one package.
func stepFor(t *testing.T, plan fixplan.Plan, pkg string) fixplan.Step {
	t.Helper()

	for _, step := range plan.Steps {
		if step.Package == pkg {
			return step
		}
	}
	t.Fatalf("plan has no step for %q: %+v", pkg, plan.Steps)
	return fixplan.Step{}
}
