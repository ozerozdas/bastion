-- name: CreateScan :one
INSERT INTO scans (asset_id, target_ref, ref_override, status, "trigger", started_at)
VALUES (
    sqlc.arg(asset_id),
    sqlc.narg(target_ref),
    sqlc.narg(ref_override),
    sqlc.arg(status),
    sqlc.arg(trigger),
    sqlc.arg(started_at)
)
RETURNING *;

-- name: GetScan :one
SELECT * FROM scans WHERE id = sqlc.arg(id);

-- name: GetActiveScanByAsset :one
-- The newest scan of one asset that is still queued or running. The MCP
-- handoff uses it to return the scan that already covers the asset instead of
-- queueing a second one. sql.ErrNoRows means the asset has no active scan.
SELECT * FROM scans
WHERE asset_id = sqlc.arg(asset_id)
  AND status IN ('queued', 'running')
  -- A branch scan (fix plan verification, #207) does not cover the asset, so
  -- it must not make a scan request look already queued.
  AND ref_override IS NULL
ORDER BY id DESC
LIMIT 1;

-- name: ListQueuedScansByTrigger :many
-- Queued scans a running server still has to pick up. The handoff poller asks
-- for trigger='api'; the id order keeps a poll deterministic.
SELECT * FROM scans
WHERE status = 'queued'
  AND "trigger" = sqlc.arg(trigger)
ORDER BY id;

-- name: MarkScanRunning :exec
-- Keep the start time a caller has already recorded; set it on the first
-- transition to running.
UPDATE scans
SET status = 'running',
    started_at = COALESCE(started_at, sqlc.arg(started_at))
WHERE id = sqlc.arg(id);

-- name: FinishScan :exec
-- Record the final state of a scan. An empty target_ref keeps the value the
-- scan was created with.
UPDATE scans
SET status = sqlc.arg(status),
    finished_at = sqlc.arg(finished_at),
    error = sqlc.narg(error),
    target_ref = COALESCE(sqlc.narg(target_ref), target_ref)
WHERE id = sqlc.arg(id);

-- name: ListScansByAsset :many
-- Newest first: ids increase with time, so ordering by id is stable even when
-- two scans share a started_at.
SELECT * FROM scans WHERE asset_id = sqlc.arg(asset_id) ORDER BY id DESC LIMIT sqlc.arg(limit);

-- name: GetPreviousSucceededScan :one
-- The newest succeeded default-branch scan of one asset older than the given
-- scan: the default baseline of a diff. Branch scans (a fix plan verification,
-- #207) are skipped: they describe a pull request, not the asset. sql.ErrNoRows
-- means the given scan is the asset's first succeeded one, so there is nothing
-- to compare against.
SELECT * FROM scans
WHERE asset_id = sqlc.arg(asset_id)
  AND status = 'succeeded'
  AND ref_override IS NULL
  AND id < sqlc.arg(id)
ORDER BY id DESC
LIMIT 1;

-- name: GetLatestSucceededScan :one
-- The asset's newest succeeded default-branch scan, the scan its open
-- findings and fix plan are read from. A branch scan is never this scan.
-- sql.ErrNoRows means the asset has not finished a scan.
SELECT * FROM scans
WHERE asset_id = sqlc.arg(asset_id)
  AND status = 'succeeded'
  AND ref_override IS NULL
ORDER BY id DESC
LIMIT 1;

-- name: FailUnfinishedScans :exec
-- Startup recovery: a scan still running when this process starts was cut
-- short by the previous process exiting, so it can never finish. A queued scan
-- is in the same position, except one the MCP handoff wrote (trigger 'api'):
-- it has no worker yet and the new server's poller picks it up, so it stays
-- queued. Handoff rows survive a restart as a result.
UPDATE scans
SET status = 'failed',
    finished_at = sqlc.arg(finished_at),
    error = sqlc.arg(error)
WHERE status = 'running'
   OR (status = 'queued' AND "trigger" <> 'api');

-- name: ListScannerRunsByScan :many
-- Scanner runs of one scan in execution order. Reading a finished scan back
-- (CLI output, reports) needs the rows InsertScannerRun wrote.
SELECT * FROM scanner_runs
WHERE scan_id = sqlc.arg(scan_id)
ORDER BY id;

-- name: InsertScannerRun :exec
INSERT INTO scanner_runs (scan_id, scanner, scanner_version, db_version, status, duration_ms, error, warning, raw_path)
VALUES (
    sqlc.arg(scan_id),
    sqlc.arg(scanner),
    sqlc.narg(scanner_version),
    sqlc.narg(db_version),
    sqlc.arg(status),
    sqlc.narg(duration_ms),
    sqlc.narg(error),
    sqlc.narg(warning),
    sqlc.narg(raw_path)
);

-- name: ListScans :many
-- Newest first, optionally narrowed to one asset. Ids increase with time, so
-- ordering by id is stable even when two scans share a started_at. The counts
-- are the findings the scan recorded after the licence policy (#39): an
-- allow-listed licence is hidden and a deny-listed one counts as high. They
-- come from one grouped read over the listed scans (see idx_findings_scan).
WITH scan_counts AS (
    SELECT
        f.scan_id,
        CAST(SUM(CASE WHEN CASE
                 WHEN f.type = 'license'
                      AND COALESCE(lpa.action, lpg.action, '') = 'deny'
                      AND f.severity IN ('low', 'medium', 'unknown') THEN 'high'
                 ELSE f.severity
             END = 'critical' THEN 1 ELSE 0 END) AS INTEGER) AS critical_count,
        CAST(SUM(CASE WHEN CASE
                 WHEN f.type = 'license'
                      AND COALESCE(lpa.action, lpg.action, '') = 'deny'
                      AND f.severity IN ('low', 'medium', 'unknown') THEN 'high'
                 ELSE f.severity
             END = 'high' THEN 1 ELSE 0 END) AS INTEGER) AS high_count,
        CAST(SUM(CASE WHEN CASE
                 WHEN f.type = 'license'
                      AND COALESCE(lpa.action, lpg.action, '') = 'deny'
                      AND f.severity IN ('low', 'medium', 'unknown') THEN 'high'
                 ELSE f.severity
             END = 'medium' THEN 1 ELSE 0 END) AS INTEGER) AS medium_count,
        CAST(SUM(CASE WHEN CASE
                 WHEN f.type = 'license'
                      AND COALESCE(lpa.action, lpg.action, '') = 'deny'
                      AND f.severity IN ('low', 'medium', 'unknown') THEN 'high'
                 ELSE f.severity
             END = 'low' THEN 1 ELSE 0 END) AS INTEGER) AS low_count,
        CAST(SUM(CASE WHEN CASE
                 WHEN f.type = 'license'
                      AND COALESCE(lpa.action, lpg.action, '') = 'deny'
                      AND f.severity IN ('low', 'medium', 'unknown') THEN 'high'
                 ELSE f.severity
             END = 'unknown' THEN 1 ELSE 0 END) AS INTEGER) AS unknown_count
    FROM findings f
    LEFT JOIN licence_policy lpa
        ON lpa.asset_id = f.asset_id AND lpa.licence = lower(f.rule_id)
    LEFT JOIN licence_policy lpg
        ON lpg.asset_id IS NULL AND lpg.licence = lower(f.rule_id)
    WHERE NOT (f.type = 'license' AND COALESCE(lpa.action, lpg.action, '') = 'allow')
    GROUP BY f.scan_id
)
SELECT
    sqlc.embed(s),
    -- The sort is a whitelisted key, not SQL: sort_key names a fixed ORDER BY
    -- expression and sort_order picks its direction. sqlc only generates
    -- arguments it sees in the SELECT list, so both travel as columns.
    CAST(sqlc.arg(sort) AS INTEGER) AS sort_key,
    CAST(sqlc.arg(order) AS INTEGER) AS sort_order,
    CAST(COALESCE(sc.critical_count, 0) AS INTEGER) AS critical_count,
    CAST(COALESCE(sc.high_count, 0) AS INTEGER) AS high_count,
    CAST(COALESCE(sc.medium_count, 0) AS INTEGER) AS medium_count,
    CAST(COALESCE(sc.low_count, 0) AS INTEGER) AS low_count,
    CAST(COALESCE(sc.unknown_count, 0) AS INTEGER) AS unknown_count
FROM scans s
JOIN assets a ON a.id = s.asset_id
LEFT JOIN scan_counts sc ON sc.scan_id = s.id
WHERE (sqlc.narg(asset_id) IS NULL OR s.asset_id = sqlc.narg(asset_id))
ORDER BY
    -- A requested column sorts first. SQLite cannot parameterize ASC/DESC, so
    -- each direction is its own CASE; the unused direction is NULL for every
    -- row and does not constrain the order. sort_key only ever picks one of
    -- these fixed expressions, so no caller text reaches the SQL.
    CASE WHEN sort_order = 0 THEN CASE sort_key
        WHEN 1 THEN COALESCE(s.started_at, '')
        WHEN 2 THEN lower(s.status)
        WHEN 3 THEN lower(a.display_name)
        WHEN 4 THEN CASE
            WHEN s.started_at IS NULL OR s.finished_at IS NULL THEN 0
            ELSE julianday(s.finished_at) - julianday(s.started_at)
        END
        WHEN 5 THEN COALESCE(sc.critical_count, 0) + COALESCE(sc.high_count, 0)
            + COALESCE(sc.medium_count, 0) + COALESCE(sc.low_count, 0)
            + COALESCE(sc.unknown_count, 0)
    END END ASC,
    CASE WHEN sort_order = 1 THEN CASE sort_key
        WHEN 1 THEN COALESCE(s.started_at, '')
        WHEN 2 THEN lower(s.status)
        WHEN 3 THEN lower(a.display_name)
        WHEN 4 THEN CASE
            WHEN s.started_at IS NULL OR s.finished_at IS NULL THEN 0
            ELSE julianday(s.finished_at) - julianday(s.started_at)
        END
        WHEN 5 THEN COALESCE(sc.critical_count, 0) + COALESCE(sc.high_count, 0)
            + COALESCE(sc.medium_count, 0) + COALESCE(sc.low_count, 0)
            + COALESCE(sc.unknown_count, 0)
    END END DESC,
    -- Stable tiebreaker: newest first, matching the default order.
    s.id DESC
LIMIT CASE WHEN sqlc.narg(limit) IS NULL THEN -1 ELSE sqlc.narg(limit) END
OFFSET CASE WHEN sqlc.narg(offset) IS NULL THEN 0 ELSE sqlc.narg(offset) END;

-- name: CountScans :one
-- Number of scans ListScans returns for the same asset filter, ignoring limit
-- and offset.
SELECT COUNT(*)
FROM scans s
WHERE (sqlc.narg(asset_id) IS NULL OR s.asset_id = sqlc.narg(asset_id));

-- name: CountFindingsByScan :one
-- Every finding one scan recorded, per severity, after the licence policy
-- (#39): the single-scan read shows the same counts as the scan list. A scan
-- that recorded nothing is all zeros.
SELECT
    CAST(COALESCE(SUM(CASE WHEN CASE
             WHEN f.type = 'license'
                  AND COALESCE(lpa.action, lpg.action, '') = 'deny'
                  AND f.severity IN ('low', 'medium', 'unknown') THEN 'high'
             ELSE f.severity
         END = 'critical' THEN 1 ELSE 0 END), 0) AS INTEGER) AS critical_count,
    CAST(COALESCE(SUM(CASE WHEN CASE
             WHEN f.type = 'license'
                  AND COALESCE(lpa.action, lpg.action, '') = 'deny'
                  AND f.severity IN ('low', 'medium', 'unknown') THEN 'high'
             ELSE f.severity
         END = 'high' THEN 1 ELSE 0 END), 0) AS INTEGER) AS high_count,
    CAST(COALESCE(SUM(CASE WHEN CASE
             WHEN f.type = 'license'
                  AND COALESCE(lpa.action, lpg.action, '') = 'deny'
                  AND f.severity IN ('low', 'medium', 'unknown') THEN 'high'
             ELSE f.severity
         END = 'medium' THEN 1 ELSE 0 END), 0) AS INTEGER) AS medium_count,
    CAST(COALESCE(SUM(CASE WHEN CASE
             WHEN f.type = 'license'
                  AND COALESCE(lpa.action, lpg.action, '') = 'deny'
                  AND f.severity IN ('low', 'medium', 'unknown') THEN 'high'
             ELSE f.severity
         END = 'low' THEN 1 ELSE 0 END), 0) AS INTEGER) AS low_count,
    CAST(COALESCE(SUM(CASE WHEN CASE
             WHEN f.type = 'license'
                  AND COALESCE(lpa.action, lpg.action, '') = 'deny'
                  AND f.severity IN ('low', 'medium', 'unknown') THEN 'high'
             ELSE f.severity
         END = 'unknown' THEN 1 ELSE 0 END), 0) AS INTEGER) AS unknown_count
FROM findings f
LEFT JOIN licence_policy lpa
    ON lpa.asset_id = f.asset_id AND lpa.licence = lower(f.rule_id)
LEFT JOIN licence_policy lpg
    ON lpg.asset_id IS NULL AND lpg.licence = lower(f.rule_id)
WHERE f.scan_id = sqlc.arg(scan_id)
  AND NOT (f.type = 'license' AND COALESCE(lpa.action, lpg.action, '') = 'allow');
