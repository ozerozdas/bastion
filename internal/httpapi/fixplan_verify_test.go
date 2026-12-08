package httpapi

import (
	"encoding/json"
	"github.com/ozerozdas/bastion/internal/fixplan"
	"net/http"
	"strings"
	"testing"

	"github.com/ozerozdas/bastion/internal/connections/github"
	"github.com/ozerozdas/bastion/internal/findings"
	"github.com/ozerozdas/bastion/internal/httpapi/gen"
	"github.com/ozerozdas/bastion/internal/reports"
)

// newVerificationServer builds the test server with the verification endpoint
// dialing baseURL through the real GitHub client. With scanEnqueuerOff the
// service is built without a scan enqueuer, so the endpoint answers 503.
func newVerificationServer(t *testing.T, baseURL string, scanEnqueuerOff bool) *testServer {
	t.Helper()

	fake := newFakeGitHub()
	fake.pullRequestFactory = func(token string) (reports.PullRequestClient, error) {
		return github.New(github.Config{Token: token, BaseURL: baseURL})
	}
	fake.scanEnqueuerOff = scanEnqueuerOff
	return newTestServerWithGitHub(t, fake)
}

// verifyFixPlan posts the verification request for the lodash step.
func verifyFixPlan(t *testing.T, ts *testServer, cookie *http.Cookie, assetID int64) *http.Response {
	t.Helper()

	return doJSON(t, ts, http.MethodPost, "/api/assets/"+itoa(assetID)+"/fix-plan/verify", map[string]any{
		"ecosystem": "npm",
		"package":   "lodash",
		"target":    "4.17.21",
	}, withBastion(cookie))
}

// TestVerifyFixPlanPullRequest proves the endpoint queues a scan of the
// recorded pull request's head commit and that the following fix plan read
// reports the verification on the step.
func TestVerifyFixPlanPullRequest(t *testing.T) {
	api, server := newFakeGitHubAPI(t)
	ts := newVerificationServer(t, server.URL, false)
	cookie := ts.login(t)

	asset := addRepoAsset(t, ts, cookie)
	seedReportScan(t, ts.db, asset.Id, "succeeded", reportAt(10),
		npmFinding(asset.Id, "CVE-2021-1111", "lodash", "4.17.0", "4.17.19", findings.SeverityCritical),
		npmFinding(asset.Id, "CVE-2021-2222", "lodash", "4.17.0", "4.17.21", findings.SeverityHigh),
	)
	recordPullRequest(t, ts, cookie, asset.Id)

	before := len(api.recorded())
	resp := verifyFixPlan(t, ts, cookie, asset.Id)
	if resp.StatusCode != http.StatusAccepted {
		t.Fatalf("status = %d, want 202; body = %s", resp.StatusCode, readBody(t, resp))
	}
	var verification gen.FixPlanVerification
	if err := json.Unmarshal(readBody(t, resp), &verification); err != nil {
		t.Fatalf("decode verification: %v", err)
	}
	if verification.Status != gen.ScanStatusQueued {
		t.Errorf("status = %q, want queued", verification.Status)
	}
	if verification.ScanId <= 0 {
		t.Fatalf("scan_id = %d, want the queued branch scan", verification.ScanId)
	}
	if verification.HeadSha != fakeHeadSHA {
		t.Errorf("head_sha = %q, want %q", verification.HeadSha, fakeHeadSHA)
	}
	if verification.Promised != 2 {
		t.Errorf("promised = %d, want the step's 2 findings", verification.Promised)
	}

	// The branch scan is a verification of the head commit, not a new
	// default-branch scan.
	var trigger, refOverride string
	err := ts.db.QueryRowContext(t.Context(),
		"SELECT trigger, COALESCE(ref_override, '') FROM scans WHERE id = ?", verification.ScanId).
		Scan(&trigger, &refOverride)
	if err != nil {
		t.Fatalf("read the queued scan: %v", err)
	}
	if trigger != "verify" {
		t.Errorf("trigger = %q, want verify", trigger)
	}
	if refOverride != fakeHeadSHA {
		t.Errorf("ref_override = %q, want %q", refOverride, fakeHeadSHA)
	}

	// The only GitHub call the verification makes is the branch head lookup;
	// the scan itself takes the resolved commit, and no branch is created.
	calls := api.recorded()[before:]
	if len(calls) != 1 {
		t.Fatalf("verification calls = %+v, want one head lookup", calls)
	}
	if got := calls[0].Method + " " + calls[0].Path; got != "GET /repos/acme/app/commits/bastion/bump-lodash-4.17.21" {
		t.Fatalf("verification call = %s, want the branch head lookup", got)
	}

	// The plan read carries the verification, whatever the scan's state is by
	// now (the test server's pipeline fails fast since it has no scanners).
	verificationStep := fixPlanVerification(t, ts, cookie, asset.Id)
	if verificationStep == nil {
		t.Fatal("plan step has no verification after the queue")
	}
	if verificationStep.ScanId != verification.ScanId {
		t.Errorf("plan verification scan_id = %d, want %d", verificationStep.ScanId, verification.ScanId)
	}
	if verificationStep.HeadSha != fakeHeadSHA {
		t.Errorf("plan verification head_sha = %q, want %q", verificationStep.HeadSha, fakeHeadSHA)
	}
	if verificationStep.Promised != 2 {
		t.Errorf("plan verification promised = %d, want 2", verificationStep.Promised)
	}
	switch verificationStep.Status {
	case gen.ScanStatusQueued, gen.ScanStatusRunning, gen.ScanStatusSucceeded,
		gen.ScanStatusFailed, gen.ScanStatusCanceled:
	default:
		t.Errorf("plan verification status = %q, want a scan status", verificationStep.Status)
	}
}

// TestVerifyFixPlanNeedsPullRequest proves a step with no recorded pull
// request is refused with 409, since there is no branch to scan.
func TestVerifyFixPlanNeedsPullRequest(t *testing.T) {
	_, server := newFakeGitHubAPI(t)
	ts := newVerificationServer(t, server.URL, false)
	cookie := ts.login(t)

	asset := addRepoAsset(t, ts, cookie)
	seedReportScan(t, ts.db, asset.Id, "succeeded", reportAt(10),
		npmFinding(asset.Id, "CVE-2021-1111", "lodash", "4.17.0", "4.17.21", findings.SeverityHigh),
	)

	resp := verifyFixPlan(t, ts, cookie, asset.Id)
	if resp.StatusCode != http.StatusConflict {
		t.Fatalf("status = %d, want 409; body = %s", resp.StatusCode, readBody(t, resp))
	}
	problem := readProblem(t, resp)
	if problem.Detail == nil || !strings.Contains(*problem.Detail, "open the pull request") {
		t.Fatalf("detail = %v, want the open-the-pull-request message", problem.Detail)
	}
}

// TestVerifyFixPlanUnavailable proves that a server built without a scan
// enqueuer reports the endpoint unavailable instead of panicking.
func TestVerifyFixPlanUnavailable(t *testing.T) {
	_, server := newFakeGitHubAPI(t)
	ts := newVerificationServer(t, server.URL, true)
	cookie := ts.login(t)

	asset := addRepoAsset(t, ts, cookie)
	seedReportScan(t, ts.db, asset.Id, "succeeded", reportAt(10),
		npmFinding(asset.Id, "CVE-2021-1111", "lodash", "4.17.0", "4.17.21", findings.SeverityHigh),
	)

	resp := verifyFixPlan(t, ts, cookie, asset.Id)
	if resp.StatusCode != http.StatusServiceUnavailable {
		t.Fatalf("status = %d, want 503; body = %s", resp.StatusCode, readBody(t, resp))
	}
}

// fixPlanVerification returns the first step's verification from the asset's
// fix plan.
func fixPlanVerification(t *testing.T, ts *testServer, cookie *http.Cookie, assetID int64) *gen.FixPlanVerification {
	t.Helper()

	resp := ts.do(t, http.MethodGet, "/api/assets/"+itoa(assetID)+"/fix-plan", withCookie(cookie))
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("fix plan status = %d, body = %s", resp.StatusCode, readBody(t, resp))
	}
	var plan gen.FixPlan
	if err := json.Unmarshal(readBody(t, resp), &plan); err != nil {
		t.Fatalf("decode fix plan: %v", err)
	}
	if len(plan.Steps) == 0 {
		t.Fatalf("fix plan has no steps: %+v", plan)
	}
	return plan.Steps[0].Verification
}

// TestFixPlanVerificationResponseMapsIntroduced keeps the introduced finding
// ids on the wire, and sends an empty list rather than null when there are none.
func TestFixPlanVerificationResponseMapsIntroduced(t *testing.T) {
	if fixPlanVerificationResponse(nil) != nil {
		t.Fatal("nil verification should map to nil")
	}
	got := fixPlanVerificationResponse(&fixplan.Verification{
		Status: "succeeded", ScanID: 7, BaseScanID: 5, HeadSHA: fakeHeadSHA,
		Promised: 3, Closed: 2, Introduced: 1, IntroducedFindingIDs: []int64{42},
	})
	if got.Closed != 2 || got.Promised != 3 || got.Introduced != 1 {
		t.Errorf("counts = %d/%d/%d, want closed 2 of 3, 1 introduced", got.Closed, got.Promised, got.Introduced)
	}
	if got.BaseScanId != 5 {
		t.Errorf("base scan = %d, want 5", got.BaseScanId)
	}
	if len(got.IntroducedFindingIds) != 1 || got.IntroducedFindingIds[0] != 42 {
		t.Errorf("introduced ids = %v, want [42]", got.IntroducedFindingIds)
	}
	empty := fixPlanVerificationResponse(&fixplan.Verification{Status: "succeeded"})
	if empty.IntroducedFindingIds == nil {
		t.Error("introduced ids = nil, want an empty list")
	}
}
