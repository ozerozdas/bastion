-- +goose NO TRANSACTION

-- Verify a fix plan pull request (#207). A verification is a scan of the pull
-- request's head commit: scans.ref_override marks such a branch scan so it can
-- never become the asset's current scan (the findings list, dashboard and fix
-- plan keep reading the default-branch scan). The row records the promise the
-- step made, so the fix plan can report how much of it the pull request closes.
--
-- The scans table is rebuilt rather than altered: SQLite cannot widen a CHECK
-- constraint, and the new "verify" trigger must be accepted. Foreign keys stay
-- off for the rebuild so dropping the old table does not cascade into every
-- finding; the table name does not change, so the child clauses keep pointing
-- at it.

-- +goose Up
PRAGMA foreign_keys = OFF;
BEGIN;
CREATE TABLE scans_new (
    id           INTEGER PRIMARY KEY AUTOINCREMENT,
    asset_id     INTEGER NOT NULL REFERENCES assets (id) ON DELETE CASCADE,
    -- Resolved git SHA or image digest at scan time.
    target_ref   TEXT,
    status       TEXT    NOT NULL DEFAULT 'queued' CHECK (status IN ('queued', 'running', 'succeeded', 'failed', 'canceled')),
    -- "trigger" is a SQLite keyword, hence the quoting.
    "trigger"    TEXT    NOT NULL DEFAULT 'ui' CHECK ("trigger" IN ('ui', 'cli', 'api', 'verify')),
    started_at   TEXT,
    finished_at  TEXT,
    error        TEXT,
    -- The commit a branch scan fetches instead of the default branch.
    ref_override TEXT
);
INSERT INTO scans_new (id, asset_id, target_ref, status, "trigger", started_at, finished_at, error, ref_override)
SELECT id, asset_id, target_ref, status, "trigger", started_at, finished_at, error, NULL FROM scans;
DROP TABLE scans;
ALTER TABLE scans_new RENAME TO scans;
CREATE INDEX idx_scans_asset ON scans (asset_id);

CREATE TABLE fix_plan_verifications (
    id                    INTEGER PRIMARY KEY AUTOINCREMENT,
    asset_id              INTEGER NOT NULL REFERENCES assets (id) ON DELETE CASCADE,
    ecosystem             TEXT    NOT NULL,
    package               TEXT    NOT NULL,
    target                TEXT    NOT NULL,
    pull_number           INTEGER NOT NULL,
    head_sha              TEXT    NOT NULL,
    base_scan_id          INTEGER NOT NULL REFERENCES scans (id) ON DELETE CASCADE,
    scan_id               INTEGER NOT NULL REFERENCES scans (id) ON DELETE CASCADE,
    promised_fingerprints TEXT    NOT NULL,
    created_at            TEXT    NOT NULL DEFAULT (strftime('%Y-%m-%dT%H:%M:%fZ', 'now')),
    UNIQUE (asset_id, ecosystem, package, target)
);

CREATE INDEX idx_fix_plan_verifications_asset ON fix_plan_verifications (asset_id);
COMMIT;
PRAGMA foreign_keys = ON;

-- +goose Down
PRAGMA foreign_keys = OFF;
BEGIN;
DROP TABLE fix_plan_verifications;
-- A branch scan has no place in the old shape, so it and its results go. The
-- rebuild runs with foreign keys off, so the cascade does not fire: the child
-- rows are deleted explicitly instead of being left orphaned.
DELETE FROM findings WHERE scan_id IN (SELECT id FROM scans WHERE "trigger" = 'verify');
DELETE FROM packages WHERE scan_id IN (SELECT id FROM scans WHERE "trigger" = 'verify');
DELETE FROM scanner_runs WHERE scan_id IN (SELECT id FROM scans WHERE "trigger" = 'verify');
UPDATE findings
SET first_seen_scan_id = NULL
WHERE first_seen_scan_id IN (SELECT id FROM scans WHERE "trigger" = 'verify');
DELETE FROM scans WHERE "trigger" = 'verify';
CREATE TABLE scans_old (
    id          INTEGER PRIMARY KEY AUTOINCREMENT,
    asset_id    INTEGER NOT NULL REFERENCES assets (id) ON DELETE CASCADE,
    target_ref  TEXT,
    status      TEXT    NOT NULL DEFAULT 'queued' CHECK (status IN ('queued', 'running', 'succeeded', 'failed', 'canceled')),
    "trigger"   TEXT    NOT NULL DEFAULT 'ui' CHECK ("trigger" IN ('ui', 'cli', 'api')),
    started_at  TEXT,
    finished_at TEXT,
    error       TEXT
);
INSERT INTO scans_old (id, asset_id, target_ref, status, "trigger", started_at, finished_at, error)
SELECT id, asset_id, target_ref, status, "trigger", started_at, finished_at, error FROM scans;
DROP TABLE scans;
ALTER TABLE scans_old RENAME TO scans;
CREATE INDEX idx_scans_asset ON scans (asset_id);
COMMIT;
PRAGMA foreign_keys = ON;
