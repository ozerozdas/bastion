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
	ID           int64  `json:"id"`
	Fingerprint  string `json:"fingerprint"`
	RuleID       string `json:"rule_id"`
	FixedVersion string `json:"fixed_version"`
	Status       string `json:"status"`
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

type recipeFixPlanStep struct {
	Package       string  `json:"package"`
	TargetVersion string  `json:"target_version"`
	FindingCount  int     `json:"finding_count"`
	FindingIDs    []int64 `json:"finding_ids"`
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
