package store

import (
	"context"
	"database/sql"
	"path/filepath"
	"testing"
)

// TestMigration15KeepsScansAndAcceptsVerify applies 00015 over a v14 database that already has a
// scan and its scanner run, and checks the rebuild keeps them and accepts the
// verify trigger.
func TestMigration15KeepsScansAndAcceptsVerify(t *testing.T) {
	ctx := context.Background()
	path := filepath.Join(t.TempDir(), "bastion.db")
	db, err := sql.Open(Driver, dataSourceName(path))
	if err != nil {
		t.Fatalf("open: %v", err)
	}
	defer func() { _ = db.Close() }()

	provider, err := newProvider(db)
	if err != nil {
		t.Fatalf("newProvider: %v", err)
	}
	if _, err := provider.UpTo(ctx, 14); err != nil {
		t.Fatalf("UpTo(14): %v", err)
	}

	if _, err := db.ExecContext(ctx, `INSERT INTO assets (kind, display_name, ref, metadata_json, created_at) VALUES ('path', 'x', '/x', '{}', '2026-01-01T00:00:00Z')`); err != nil {
		t.Fatalf("insert asset: %v", err)
	}
	if _, err := db.ExecContext(ctx, `INSERT INTO scans (asset_id, status, "trigger") VALUES (1, 'succeeded', 'cli')`); err != nil {
		t.Fatalf("insert scan: %v", err)
	}
	if _, err := db.ExecContext(ctx, `INSERT INTO scanner_runs (scan_id, scanner) VALUES (1, 'trivy')`); err != nil {
		t.Fatalf("insert scanner run: %v", err)
	}

	if _, err := provider.Up(ctx); err != nil {
		t.Fatalf("Up: %v", err)
	}

	var scans, runs int
	if err := db.QueryRowContext(ctx, `SELECT COUNT(*) FROM scans`).Scan(&scans); err != nil {
		t.Fatalf("count scans: %v", err)
	}
	if err := db.QueryRowContext(ctx, `SELECT COUNT(*) FROM scanner_runs`).Scan(&runs); err != nil {
		t.Fatalf("count scanner runs: %v", err)
	}
	if scans != 1 || runs != 1 {
		t.Fatalf("scans/scanner_runs = %d/%d, want 1/1 (no cascade)", scans, runs)
	}
	if _, err := db.ExecContext(ctx, `INSERT INTO scans (asset_id, status, "trigger", ref_override) VALUES (1, 'queued', 'verify', 'abc')`); err != nil {
		t.Fatalf("insert verify scan: %v", err)
	}

	// Populate both scans so Down has rows to keep and rows to remove.
	if _, err := db.ExecContext(ctx, `INSERT INTO findings (scan_id, asset_id, type, fingerprint, severity, title, scanner) VALUES (1, 1, 'vulnerability', 'fp-cli', 'high', 'kept', 'trivy')`); err != nil {
		t.Fatalf("insert cli finding: %v", err)
	}
	if _, err := db.ExecContext(ctx, `INSERT INTO findings (scan_id, asset_id, type, fingerprint, severity, title, scanner) VALUES (2, 1, 'vulnerability', 'fp-verify', 'high', 'branch', 'trivy')`); err != nil {
		t.Fatalf("insert verify finding: %v", err)
	}
	if _, err := db.ExecContext(ctx, `INSERT INTO scanner_runs (scan_id, scanner) VALUES (2, 'grype')`); err != nil {
		t.Fatalf("insert verify scanner run: %v", err)
	}

	if _, err := provider.DownTo(ctx, 14); err != nil {
		t.Fatalf("DownTo(14): %v", err)
	}
	if err := db.QueryRowContext(ctx, `SELECT COUNT(*) FROM scans`).Scan(&scans); err != nil {
		t.Fatalf("count scans after Down: %v", err)
	}
	if err := db.QueryRowContext(ctx, `SELECT COUNT(*) FROM scanner_runs`).Scan(&runs); err != nil {
		t.Fatalf("count scanner runs after Down: %v", err)
	}
	var countFindings int
	if err := db.QueryRowContext(ctx, `SELECT COUNT(*) FROM findings`).Scan(&countFindings); err != nil {
		t.Fatalf("count findings after Down: %v", err)
	}
	if scans != 1 || runs != 1 || countFindings != 1 {
		t.Fatalf("after Down scans/scanner_runs/findings = %d/%d/%d, want 1/1/1", scans, runs, countFindings)
	}
	var trigger string
	if err := db.QueryRowContext(ctx, `SELECT "trigger" FROM scans WHERE id = 1`).Scan(&trigger); err != nil {
		t.Fatalf("read surviving scan: %v", err)
	}
	if trigger != "cli" {
		t.Fatalf("surviving scan trigger = %q, want cli", trigger)
	}
	var fingerprint string
	if err := db.QueryRowContext(ctx, `SELECT fingerprint FROM findings WHERE scan_id = 1`).Scan(&fingerprint); err != nil {
		t.Fatalf("read surviving finding: %v", err)
	}
	if fingerprint != "fp-cli" {
		t.Fatalf("surviving finding = %q, want fp-cli", fingerprint)
	}
}
