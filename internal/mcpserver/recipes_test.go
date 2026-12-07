package mcpserver_test

// These tests run the four documented MCP recipes (skills/bastion-*) end to end
// against a seeded demo project, through the real server. Each test makes the
// same tool calls in the same order its recipe says, so a renamed tool, a
// dropped field or a recipe that drifts from the server fails here.

import (
	"context"
	"database/sql"
	"strings"
	"testing"
	"time"

	"github.com/modelcontextprotocol/go-sdk/mcp"

	"github.com/ozerozdas/bastion/internal/findings"
	"github.com/ozerozdas/bastion/internal/mcpserver"
)

// recipeProject is the demo asset and the scans the recipes work on: one
// finding fixed by the second scan, two vulnerabilities and a secret that are
// new in it, and one misconfiguration that persists.
type recipeProject struct {
	asset      findings.Asset
	firstScan  int64
	secondScan int64
	// Rules seeded into the demo, named so a test can assert on them.
	fixedRule      string
	newCritical    string
	newHigh        string
	persistingRule string
	secretRule     string
}

func seedRecipeProject(t *testing.T) (*sql.DB, recipeProject) {
	t.Helper()

	db := openTestDB(t)
	asset := seedAsset(t, db, findings.AssetKindRepo, "acme/payments", "acme/payments")

	// A vulnerability the second scan fixes, and a misconfiguration found by
	// both scans in a test fixture.
	fixed := recipeFinding(asset.ID, findings.TypeVulnerability, "CVE-2026-0201",
		findings.SeverityCritical, "openssl", "1.0.0", "1.2.3", "go.mod")
	persisting := recipeFinding(asset.ID, findings.TypeMisconfig, "DS001",
		findings.SeverityLow, "", "", "", "tests/a/Dockerfile")

	// New in the second scan: two upgradable vulnerabilities and a leaked key
	// an agent must never suppress.
	newCritical := recipeFinding(asset.ID, findings.TypeVulnerability, "CVE-2026-0202",
		findings.SeverityCritical, "libbar", "3.0.0", "3.0.1", "go.mod")
	newHigh := recipeFinding(asset.ID, findings.TypeVulnerability, "CVE-2026-0203",
		findings.SeverityHigh, "libfoo", "2.0.0", "2.1.0", "go.mod")
	leaked := recipeFinding(asset.ID, findings.TypeSecret, "generic-api-key",
		findings.SeverityHigh, "", "", "", "tests/key.txt")

	first := seedScan(t, db, asset.ID, time.Now().Add(-time.Hour), fixed, persisting)
	second := seedScan(t, db, asset.ID, time.Now(), persisting, newCritical, newHigh, leaked)

	return db, recipeProject{
		asset:          asset,
		firstScan:      first,
		secondScan:     second,
		fixedRule:      "CVE-2026-0201",
		newCritical:    "CVE-2026-0202",
		newHigh:        "CVE-2026-0203",
		persistingRule: "DS001",
		secretRule:     "generic-api-key",
	}
}

// recipeFinding builds a finding like a scanner would, with the fingerprint the
// store expects.
func recipeFinding(assetID int64, kind findings.Type, ruleID string, severity findings.Severity,
	pkg, installed, fixed, location string,
) findings.Finding {
	finding := findings.Finding{
		AssetID:        assetID,
		Type:           kind,
		RuleID:         ruleID,
		Severity:       severity,
		Title:          ruleID + " in " + location,
		PackageName:    pkg,
		PackageVersion: installed,
		FixedVersion:   fixed,
		Ecosystem:      "go",
		Location:       location,
		Scanner:        "trivy",
		Occurrences:    1,
	}
	if kind == findings.TypeMisconfig {
		finding.Ecosystem = ""
	}
	if kind == findings.TypeSecret {
		finding.Ecosystem = ""
		finding.SecretHMAC = "demo-hmac"
	}
	finding.Fingerprint = findings.Fingerprint(assetID, finding)
	return finding
}

type recipeAssetList struct {
	Assets []struct {
		ID   int64  `json:"id"`
		Kind string `json:"kind"`
	} `json:"assets"`
}

type recipeFindingItem struct {
	ID              int64  `json:"id"`
	Fingerprint     string `json:"fingerprint"`
	RuleID          string `json:"rule_id"`
	Severity        string `json:"severity"`
	PackageName     string `json:"package_name"`
	Location        string `json:"location"`
	FixedVersion    string `json:"fixed_version"`
	Status          string `json:"status"`
	DecidedBy       string `json:"decided_by"`
	Reason          string `json:"reason"`
	ExpiresAt       string `json:"expires_at"`
	FirstSeenScanID *int64 `json:"first_seen_scan_id"`
}

type recipeFindingList struct {
	Findings []recipeFindingItem `json:"findings"`
	Total    int                 `json:"total"`
}

type recipeSeverityCounts struct {
	Critical int `json:"critical"`
	High     int `json:"high"`
	Low      int `json:"low"`
}

type recipeFactor struct {
	Name   string  `json:"name"`
	Value  float64 `json:"value"`
	Detail string  `json:"detail"`
}

type recipeFixPlanStep struct {
	Ecosystem      string               `json:"ecosystem"`
	Package        string               `json:"package"`
	TargetVersion  string               `json:"target_version"`
	FindingCount   int                  `json:"finding_count"`
	SeverityCounts recipeSeverityCounts `json:"severity_counts"`
	FindingIDs     []int64              `json:"finding_ids"`
	Factors        []recipeFactor       `json:"factors"`
}

type recipeFixPlan struct {
	Steps []recipeFixPlanStep `json:"steps"`
}

type recipeDiff struct {
	ScanID        int64               `json:"scan_id"`
	AgainstScanID int64               `json:"against_scan_id"`
	New           []recipeFindingItem `json:"new"`
	Fixed         []recipeFindingItem `json:"fixed"`
	Persisting    []recipeFindingItem `json:"persisting"`
	Counts        struct {
		New        recipeSeverityCounts `json:"new"`
		Fixed      recipeSeverityCounts `json:"fixed"`
		Persisting recipeSeverityCounts `json:"persisting"`
	} `json:"counts"`
}

func newRecipeSession(t *testing.T, db *sql.DB) *mcp.ClientSession {
	t.Helper()

	return newSession(t, mcpserver.Config{
		Assets:  newAssetsService(t, db),
		Reports: newReportsService(t, db),
	})
}

// TestRecipeTriage runs skills/bastion-triage: assets → open critical/high
// findings → the fix plan that closes them → the latest diff for what is new.
func TestRecipeTriage(t *testing.T) {
	db, demo := seedRecipeProject(t)
	session := newRecipeSession(t, db)

	assets := call[envelope[recipeAssetList]](t, session, "list_assets", nil)
	if assets.UntrustedContent != mcpserver.UntrustedNotice {
		t.Errorf("list_assets untrusted_content = %q", assets.UntrustedContent)
	}
	if len(assets.Data.Assets) != 1 || assets.Data.Assets[0].ID != demo.asset.ID {
		t.Fatalf("assets = %+v, want the demo repo", assets.Data.Assets)
	}

	critical := call[envelope[recipeFindingList]](t, session, "list_findings", map[string]any{
		"asset_id": demo.asset.ID, "status": "open", "severity": "critical", "hide_tests": true,
	})
	if critical.Data.Total != 1 || critical.Data.Findings[0].RuleID != demo.newCritical {
		t.Fatalf("critical findings = %+v, want %s", critical.Data, demo.newCritical)
	}

	high := call[envelope[recipeFindingList]](t, session, "list_findings", map[string]any{
		"asset_id": demo.asset.ID, "status": "open", "severity": "high", "hide_tests": true,
	})
	if !hasRule(high.Data.Findings, demo.newHigh) {
		t.Errorf("high findings = %+v, want %s", high.Data.Findings, demo.newHigh)
	}

	plan := call[envelope[recipeFixPlan]](t, session, "get_fix_plan", map[string]any{
		"asset_id": demo.asset.ID,
	})
	step, ok := findStep(plan.Data, "libbar")
	if !ok {
		t.Fatalf("fix plan has no libbar step: %+v", plan.Data.Steps)
	}
	if step.TargetVersion != "3.0.1" || step.FindingCount != 1 ||
		len(step.FindingIDs) != 1 || step.FindingIDs[0] != critical.Data.Findings[0].ID {
		t.Errorf("libbar step = %+v, want target 3.0.1 closing finding %d",
			step, critical.Data.Findings[0].ID)
	}
	if step.Ecosystem != "go" || step.SeverityCounts.Critical != 1 {
		t.Errorf("libbar ecosystem/severity_counts = %q/%+v, want go with 1 critical",
			step.Ecosystem, step.SeverityCounts)
	}
	// The triage recipe explains the order with the score factors.
	if len(step.Factors) == 0 {
		t.Fatal("libbar step has no factors")
	}
	if step.Factors[0].Name != "severity" || step.Factors[0].Value != 10 || step.Factors[0].Detail == "" {
		t.Errorf("first factor = %+v, want the severity weight 10 with a detail", step.Factors[0])
	}

	diff := call[envelope[recipeDiff]](t, session, "diff_scans", map[string]any{
		"asset_id": demo.asset.ID,
	})
	if diff.Data.ScanID != demo.secondScan || diff.Data.AgainstScanID != demo.firstScan {
		t.Errorf("diffed %d against %d, want %d against %d",
			diff.Data.ScanID, diff.Data.AgainstScanID, demo.secondScan, demo.firstScan)
	}
	if !hasRule(diff.Data.New, demo.newCritical) {
		t.Errorf("new = %+v, want %s marked new", diff.Data.New, demo.newCritical)
	}
	if !hasRule(diff.Data.Fixed, demo.fixedRule) {
		t.Errorf("fixed = %+v, want %s marked fixed", diff.Data.Fixed, demo.fixedRule)
	}
}

// TestRecipeSuppressions runs skills/bastion-suppressions: find the pattern,
// propose a rule, prove it closed nothing, and refuse a secret proposal.
func TestRecipeSuppressions(t *testing.T) {
	db, demo := seedRecipeProject(t)
	session := newRecipeSession(t, db)

	matches := call[envelope[recipeFindingList]](t, session, "list_findings", map[string]any{
		"asset_id": demo.asset.ID, "status": "open", "type": "misconfig", "query": "tests/",
	})
	if matches.Data.Total != 1 || matches.Data.Findings[0].RuleID != demo.persistingRule {
		t.Fatalf("misconfig matches = %+v, want the tests/ fixture", matches.Data)
	}
	fingerprint := matches.Data.Findings[0].Fingerprint
	if fingerprint == "" {
		t.Fatal("list_findings returned an empty fingerprint")
	}

	proposal := call[struct {
		ProposalID int64  `json:"proposal_id"`
		Status     string `json:"status"`
	}](t, session, "propose_finding_rule", map[string]any{
		"asset_id":     demo.asset.ID,
		"finding_type": "misconfig",
		"path_glob":    "tests/*",
		"state":        "false_positive",
		"reason":       "tests/a/Dockerfile is a fixture, not deployed",
	})
	if proposal.ProposalID <= 0 || proposal.Status != "proposed" {
		t.Fatalf("proposal = %+v, want a stored proposal", proposal)
	}

	// A proposal closes nothing until the user approves it.
	ignored := call[envelope[recipeFindingList]](t, session, "list_findings", map[string]any{
		"asset_id": demo.asset.ID, "status": "ignored",
	})
	if ignored.Data.Total != 0 {
		t.Fatalf("ignored after a proposal = %d, want 0", ignored.Data.Total)
	}

	// The recipe's guardrail: secrets are refused, so the leaked key stays open.
	message := callError(t, session, "propose_finding_rule", map[string]any{
		"asset_id":     demo.asset.ID,
		"finding_type": "secret",
		"rule_id":      demo.secretRule,
		"state":        "false_positive",
		"reason":       "demo",
	})
	if !strings.Contains(message, "cannot propose") {
		t.Errorf("secret proposal error = %q, want a refusal", message)
	}
	open := call[envelope[recipeFindingList]](t, session, "list_findings", map[string]any{
		"asset_id": demo.asset.ID, "type": "secret",
	})
	if open.Data.Total != 1 || open.Data.Findings[0].Status != "open" {
		t.Fatalf("secret findings = %+v, want the leaked key still open", open.Data)
	}

	// Workflow: close one finding now. The recipe sets a state with a reason and
	// an expiry, confirms it through list_findings, then reopens it.
	closed := call[struct {
		Updated   int    `json:"updated"`
		DecidedBy string `json:"decided_by"`
	}](t, session, "set_finding_state", map[string]any{
		"asset_id":     demo.asset.ID,
		"fingerprints": []string{fingerprint},
		"state":        "accepted_risk",
		"reason":       "tests/a/Dockerfile is a fixture, accepted until the next release",
		"expires_at":   "2030-01-01",
	})
	if closed.Updated != 1 || closed.DecidedBy != "agent" {
		t.Fatalf("set_finding_state = %+v, want one agent decision", closed)
	}
	ignoredNow := call[envelope[recipeFindingList]](t, session, "list_findings", map[string]any{
		"asset_id": demo.asset.ID, "status": "ignored",
	})
	if ignoredNow.Data.Total != 1 || !hasFingerprint(ignoredNow.Data.Findings, fingerprint) {
		t.Fatalf("ignored after set_finding_state = %+v, want %s", ignoredNow.Data, fingerprint)
	}
	decision := ignoredNow.Data.Findings[0]
	if decision.Status != "ignored" || decision.DecidedBy != "agent" ||
		decision.Reason == "" || decision.ExpiresAt == "" {
		t.Errorf("decision = %+v, want an agent decision with its reason and expiry", decision)
	}

	reopened := call[struct {
		Cleared int `json:"cleared"`
	}](t, session, "clear_finding_state", map[string]any{
		"asset_id": demo.asset.ID, "fingerprints": []string{fingerprint},
	})
	if reopened.Cleared != 1 {
		t.Fatalf("clear_finding_state = %+v, want one decision removed", reopened)
	}
	stillOpen := call[envelope[recipeFindingList]](t, session, "list_findings", map[string]any{
		"asset_id": demo.asset.ID, "status": "open", "type": "misconfig", "query": "tests/",
	})
	if stillOpen.Data.Total != 1 || stillOpen.Data.Findings[0].Fingerprint != fingerprint ||
		stillOpen.Data.Findings[0].Status != "open" {
		t.Fatalf("open after clear_finding_state = %+v, want %s open again",
			stillOpen.Data, fingerprint)
	}
}

// TestRecipeUpgradePR runs skills/bastion-upgrade-pr: pick the top upgrade,
// confirm its findings are open, and prove no MCP tool opens the pull request.
func TestRecipeUpgradePR(t *testing.T) {
	db, demo := seedRecipeProject(t)
	session := newRecipeSession(t, db)

	assets := call[envelope[recipeAssetList]](t, session, "list_assets", nil)
	if len(assets.Data.Assets) != 1 || assets.Data.Assets[0].Kind != string(findings.AssetKindRepo) {
		t.Fatalf("assets = %+v, want the repo", assets.Data.Assets)
	}

	plan := call[envelope[recipeFixPlan]](t, session, "get_fix_plan", map[string]any{
		"asset_id": demo.asset.ID,
	})
	step, ok := findStep(plan.Data, "libbar")
	if !ok {
		t.Fatalf("fix plan has no libbar step: %+v", plan.Data.Steps)
	}

	findingsList := call[envelope[recipeFindingList]](t, session, "list_findings", map[string]any{
		"asset_id": demo.asset.ID, "query": step.Package,
	})
	if findingsList.Data.Total != 1 ||
		findingsList.Data.Findings[0].ID != step.FindingIDs[0] ||
		findingsList.Data.Findings[0].FixedVersion != step.TargetVersion ||
		findingsList.Data.Findings[0].Status != "open" {
		t.Fatalf("findings for %s = %+v, want the open finding fixed by %s",
			step.Package, findingsList.Data, step.TargetVersion)
	}

	// The recipe sends the user to the web UI or HTTP API for the pull
	// request because the server has no such tool. Keep that true.
	tools, err := session.ListTools(context.Background(), nil)
	if err != nil {
		t.Fatalf("ListTools: %v", err)
	}
	for _, tool := range tools.Tools {
		name := strings.ToLower(tool.Name)
		if strings.Contains(name, "pull") || strings.Contains(name, "merge") {
			t.Errorf("MCP tool %q looks like a pull-request write tool; the recipe says none exists", tool.Name)
		}
	}
}

// TestRecipeExplainDiff runs skills/bastion-explain-diff: diff the last two
// scans, then name the upgrade that closes each new finding.
func TestRecipeExplainDiff(t *testing.T) {
	db, demo := seedRecipeProject(t)
	session := newRecipeSession(t, db)

	diff := call[envelope[recipeDiff]](t, session, "diff_scans", map[string]any{
		"asset_id": demo.asset.ID,
	})
	if diff.UntrustedContent != mcpserver.UntrustedNotice {
		t.Errorf("diff_scans untrusted_content = %q", diff.UntrustedContent)
	}
	if diff.Data.ScanID != demo.secondScan || diff.Data.AgainstScanID != demo.firstScan {
		t.Fatalf("diffed %d against %d, want %d against %d",
			diff.Data.ScanID, diff.Data.AgainstScanID, demo.secondScan, demo.firstScan)
	}
	if !hasRule(diff.Data.New, demo.newCritical) || !hasRule(diff.Data.New, demo.newHigh) {
		t.Errorf("new = %+v, want both new CVEs", diff.Data.New)
	}
	if !hasRule(diff.Data.Fixed, demo.fixedRule) {
		t.Errorf("fixed = %+v, want %s", diff.Data.Fixed, demo.fixedRule)
	}
	if !hasRule(diff.Data.Persisting, demo.persistingRule) {
		t.Errorf("persisting = %+v, want %s", diff.Data.Persisting, demo.persistingRule)
	}
	// Two new high findings: the CVE and the leaked secret, which no upgrade
	// closes.
	if diff.Data.Counts.New.Critical != 1 || diff.Data.Counts.New.High != 2 ||
		diff.Data.Counts.Fixed.Critical != 1 || diff.Data.Counts.Persisting.Low != 1 {
		t.Errorf("counts = %+v, want 1 new critical, 2 new high, 1 fixed critical, 1 persisting low",
			diff.Data.Counts)
	}

	// The recipe's three comparison forms: a scan against its previous
	// succeeded scan, and an explicit pair, must both return the same evidence.
	previous := call[envelope[recipeDiff]](t, session, "diff_scans", map[string]any{
		"scan_id": demo.secondScan,
	})
	assertRecipeDiff(t, "scan_id only", previous.Data, demo)
	explicit := call[envelope[recipeDiff]](t, session, "diff_scans", map[string]any{
		"scan_id": demo.secondScan, "against_scan_id": demo.firstScan,
	})
	assertRecipeDiff(t, "scan_id and against_scan_id", explicit.Data, demo)

	// The fields the recipe tells the agent to report: what each new finding is
	// and how long a persisting one has persisted.
	newCriticalItem, ok := findFinding(diff.Data.New, demo.newCritical)
	if !ok {
		t.Fatalf("new = %+v, want %s", diff.Data.New, demo.newCritical)
	}
	if newCriticalItem.Severity != "critical" || newCriticalItem.PackageName != "libbar" ||
		newCriticalItem.Location != "go.mod" || newCriticalItem.FixedVersion != "3.0.1" {
		t.Errorf("new critical = %+v, want critical libbar in go.mod fixed by 3.0.1", newCriticalItem)
	}
	if newCriticalItem.FirstSeenScanID == nil || *newCriticalItem.FirstSeenScanID != demo.secondScan {
		t.Errorf("new critical first_seen_scan_id = %v, want %d",
			newCriticalItem.FirstSeenScanID, demo.secondScan)
	}
	persistingItem, ok := findFinding(diff.Data.Persisting, demo.persistingRule)
	if !ok {
		t.Fatalf("persisting = %+v, want %s", diff.Data.Persisting, demo.persistingRule)
	}
	if persistingItem.FirstSeenScanID == nil || *persistingItem.FirstSeenScanID != demo.firstScan {
		t.Errorf("persisting %s first_seen_scan_id = %v, want %d",
			demo.persistingRule, persistingItem.FirstSeenScanID, demo.firstScan)
	}

	// The diff alone does not say what to do; the fix plan names the upgrade
	// for each new finding with a known fix.
	newCriticalID := findingID(diff.Data.New, demo.newCritical)
	if newCriticalID == 0 {
		t.Fatalf("new critical finding %s is missing", demo.newCritical)
	}
	plan := call[envelope[recipeFixPlan]](t, session, "get_fix_plan", map[string]any{
		"asset_id": demo.asset.ID,
	})
	step, ok := findStepByFindingID(plan.Data, newCriticalID)
	if !ok {
		t.Fatalf("no fix plan step closes finding %d: %+v", newCriticalID, plan.Data.Steps)
	}
	if step.Package != "libbar" || step.TargetVersion != "3.0.1" {
		t.Errorf("step = %+v, want libbar -> 3.0.1", step)
	}
}

func hasRule(list []recipeFindingItem, ruleID string) bool {
	for _, item := range list {
		if item.RuleID == ruleID {
			return true
		}
	}
	return false
}

func hasFingerprint(list []recipeFindingItem, fingerprint string) bool {
	for _, item := range list {
		if item.Fingerprint == fingerprint {
			return true
		}
	}
	return false
}

func findFinding(list []recipeFindingItem, ruleID string) (recipeFindingItem, bool) {
	for _, item := range list {
		if item.RuleID == ruleID {
			return item, true
		}
	}
	return recipeFindingItem{}, false
}

// assertRecipeDiff checks that one of the recipe's comparison forms returned
// the same scan pair, groups and counts as the asset-based call.
func assertRecipeDiff(t *testing.T, label string, diff recipeDiff, demo recipeProject) {
	t.Helper()

	if diff.ScanID != demo.secondScan || diff.AgainstScanID != demo.firstScan {
		t.Errorf("%s: diffed %d against %d, want %d against %d",
			label, diff.ScanID, diff.AgainstScanID, demo.secondScan, demo.firstScan)
	}
	if diff.Counts.New.Critical != 1 || diff.Counts.New.High != 2 ||
		diff.Counts.Fixed.Critical != 1 || diff.Counts.Persisting.Low != 1 {
		t.Errorf("%s: counts = %+v, want 1 new critical, 2 new high, 1 fixed critical, 1 persisting low",
			label, diff.Counts)
	}
	if !hasRule(diff.New, demo.newCritical) || !hasRule(diff.Fixed, demo.fixedRule) ||
		!hasRule(diff.Persisting, demo.persistingRule) {
		t.Errorf("%s: groups = %+v / %+v / %+v, want %s new, %s fixed, %s persisting",
			label, diff.New, diff.Fixed, diff.Persisting,
			demo.newCritical, demo.fixedRule, demo.persistingRule)
	}
}

func findingID(list []recipeFindingItem, ruleID string) int64 {
	for _, item := range list {
		if item.RuleID == ruleID {
			return item.ID
		}
	}
	return 0
}

func findStep(plan recipeFixPlan, pkg string) (recipeFixPlanStep, bool) {
	for _, step := range plan.Steps {
		if step.Package == pkg {
			return step, true
		}
	}
	return recipeFixPlanStep{}, false
}

func findStepByFindingID(plan recipeFixPlan, id int64) (recipeFixPlanStep, bool) {
	for _, step := range plan.Steps {
		for _, findingID := range step.FindingIDs {
			if findingID == id {
				return step, true
			}
		}
	}
	return recipeFixPlanStep{}, false
}
