-- name: CreateAsset :one
INSERT INTO assets (kind, connection_id, display_name, ref, default_branch, metadata_json, created_at)
VALUES (
    sqlc.arg(kind),
    sqlc.narg(connection_id),
    sqlc.arg(display_name),
    sqlc.arg(ref),
    sqlc.narg(default_branch),
    sqlc.arg(metadata_json),
    sqlc.arg(created_at)
)
RETURNING *;

-- name: GetOrCreateAsset :one
-- Resolve the asset a scan targets, creating it the first time it is seen. A
-- repeat target keeps its row and id (findings fingerprints depend on the id);
-- only the display fields are refreshed, and optional fields are filled when
-- the caller provides them but never cleared.
INSERT INTO assets (kind, connection_id, display_name, ref, default_branch, metadata_json, created_at)
VALUES (
    sqlc.arg(kind),
    sqlc.narg(connection_id),
    sqlc.arg(display_name),
    sqlc.arg(ref),
    sqlc.narg(default_branch),
    sqlc.arg(metadata_json),
    sqlc.arg(created_at)
)
ON CONFLICT (kind, ref) DO UPDATE SET
    display_name   = excluded.display_name,
    connection_id  = COALESCE(excluded.connection_id, assets.connection_id),
    default_branch = COALESCE(excluded.default_branch, assets.default_branch)
RETURNING *;

-- name: GetAsset :one
SELECT * FROM assets WHERE id = sqlc.arg(id);

-- name: ArchiveAsset :one
-- Soft delete: the row stays so historical scans keep their findings.
UPDATE assets SET archived_at = sqlc.arg(archived_at) WHERE id = sqlc.arg(id)
RETURNING *;

-- name: ArchiveImageAssetsForConnection :execrows
-- Removing a connection archives its ECR images in the same transaction: the
-- rows stay for history, but their findings leave the open lists exactly as
-- when an asset is archived by hand.
UPDATE assets
SET archived_at = sqlc.arg(archived_at)
WHERE kind = 'image'
  AND connection_id = sqlc.arg(connection_id)
  AND archived_at IS NULL;

-- name: CountImageAssetsByConnection :many
-- Non-archived image assets per connection, so a list read shows how many a
-- removal would archive without one query per connection.
SELECT connection_id, CAST(COUNT(*) AS INTEGER) AS image_count
FROM assets
WHERE kind = 'image'
  AND connection_id IS NOT NULL
  AND archived_at IS NULL
GROUP BY connection_id;

-- name: CountImageAssetsForConnection :one
-- Non-archived image assets of one connection, for a single-connection read.
SELECT CAST(COUNT(*) AS INTEGER) AS image_count
FROM assets
WHERE kind = 'image'
  AND connection_id = sqlc.arg(connection_id)
  AND archived_at IS NULL;

-- name: ListAssets :many
SELECT * FROM assets WHERE archived_at IS NULL ORDER BY display_name, id;

-- name: SetAssetScanSchedule :one
-- Set one asset's schedule. An archived asset is not updatable: the query
-- returns no row and the service reports it as not found, the same answer an
-- unknown id gets.
UPDATE assets
SET scan_schedule = sqlc.arg(scan_schedule)
WHERE id = sqlc.arg(id) AND archived_at IS NULL
RETURNING *;

-- name: ListAssetScheduleTargets :many
-- Assets that have a schedule, with the timestamp of their newest scan of any
-- status. scans has no created_at column, so the newest row (MAX(id)) is timed
-- by its start, falling back to its finish: a scan canceled while still queued
-- never started. A NULL last_scan_at with a scan_id means the newest scan has
-- neither timestamp; a NULL scan_id means the asset was never scanned.
WITH newest_scan AS (
    SELECT s.asset_id, s.id AS scan_id,
           COALESCE(s.started_at, s.finished_at) AS last_scan_at
    FROM scans s
    WHERE s.id = (
        SELECT MAX(s2.id)
        FROM scans s2
        WHERE s2.asset_id = s.asset_id
          -- A branch scan (fix plan verification, #207) is not the asset's
          -- last scan.
          AND s2.ref_override IS NULL
    )
)
SELECT
    a.id,
    a.scan_schedule,
    ns.scan_id,
    ns.last_scan_at
FROM assets a
LEFT JOIN newest_scan ns ON ns.asset_id = a.id
WHERE a.archived_at IS NULL
  AND a.scan_schedule <> 'off'
ORDER BY a.id;

-- name: GetAssetByKindRef :one
SELECT * FROM assets WHERE kind = sqlc.arg(kind) AND ref = sqlc.arg(ref);

-- name: GetRepoAssetByRefFold :one
-- The repo asset a source URL names, matched without regard to case: GitHub
-- owner and repository names are case-insensitive, so a label that says
-- github.com/Owner/Repo still finds the asset tracked as owner/repo.
SELECT * FROM assets WHERE kind = 'repo' AND ref = sqlc.arg(ref) COLLATE NOCASE;

-- name: ListAssetRefsByKind :many
-- The refs of every asset of one kind, so discovery can mark the ones already
-- tracked without loading whole rows.
SELECT ref FROM assets WHERE kind = sqlc.arg(kind);

-- name: UnarchiveAsset :one
-- Re-adding an archived asset revives its row, so its historical scans and
-- findings keep pointing at the same id (fingerprints include it).
UPDATE assets SET archived_at = NULL WHERE id = sqlc.arg(id)
RETURNING *;

-- name: ListAssetSummaries :many
-- Every non-archived asset with its newest scan and the open severity counts of
-- its newest succeeded scan. The counts use the dashboard scope: a live
-- decision in finding_states hides its finding, an expired one does not (#32),
-- and a failed or running newest scan does not shadow the last complete report.
WITH newest_scan AS (
    SELECT s.asset_id, s.id AS scan_id, s.status, s.finished_at
    FROM scans s
    WHERE s.id = (
        SELECT MAX(s2.id)
        FROM scans s2
        WHERE s2.asset_id = s.asset_id
          -- A branch scan (fix plan verification, #207) is not the asset's
          -- last scan.
          AND s2.ref_override IS NULL
    )
),
last_succeeded AS (
    SELECT s.asset_id, s.id AS scan_id
    FROM scans s
    WHERE s.status = 'succeeded'
      AND s.id = (
          SELECT MAX(s2.id)
          FROM scans s2
          WHERE s2.asset_id = s.asset_id AND s2.status = 'succeeded'
            AND s2.ref_override IS NULL
      )
),
open_severity AS (
    SELECT
        f.asset_id,
        SUM(CASE WHEN CASE
                 WHEN f.type = 'license'
                      AND COALESCE(lpa.action, lpg.action) = 'deny'
                      AND f.severity IN ('low', 'medium', 'unknown') THEN 'high'
                 ELSE f.severity
             END = 'critical' THEN 1 ELSE 0 END) AS open_critical,
        SUM(CASE WHEN CASE
                 WHEN f.type = 'license'
                      AND COALESCE(lpa.action, lpg.action) = 'deny'
                      AND f.severity IN ('low', 'medium', 'unknown') THEN 'high'
                 ELSE f.severity
             END = 'high' THEN 1 ELSE 0 END) AS open_high,
        SUM(CASE WHEN CASE
                 WHEN f.type = 'license'
                      AND COALESCE(lpa.action, lpg.action) = 'deny'
                      AND f.severity IN ('low', 'medium', 'unknown') THEN 'high'
                 ELSE f.severity
             END = 'medium' THEN 1 ELSE 0 END) AS open_medium,
        SUM(CASE WHEN CASE
                 WHEN f.type = 'license'
                      AND COALESCE(lpa.action, lpg.action) = 'deny'
                      AND f.severity IN ('low', 'medium', 'unknown') THEN 'high'
                 ELSE f.severity
             END = 'low' THEN 1 ELSE 0 END) AS open_low,
        SUM(CASE WHEN CASE
                 WHEN f.type = 'license'
                      AND COALESCE(lpa.action, lpg.action) = 'deny'
                      AND f.severity IN ('low', 'medium', 'unknown') THEN 'high'
                 ELSE f.severity
             END = 'unknown' THEN 1 ELSE 0 END) AS open_unknown
    FROM findings f
    JOIN last_succeeded ls ON ls.scan_id = f.scan_id
    LEFT JOIN finding_states fs
        ON fs.asset_id = f.asset_id AND fs.fingerprint = f.fingerprint
    LEFT JOIN licence_policy lpa
        ON lpa.asset_id = f.asset_id AND lpa.licence = lower(f.rule_id)
    LEFT JOIN licence_policy lpg
        ON lpg.asset_id IS NULL AND lpg.licence = lower(f.rule_id)
    WHERE f.status = 'open'
      AND (fs.id IS NULL OR fs.expires_at <= CAST(sqlc.arg(now) AS TEXT))
      AND NOT (f.type = 'license' AND COALESCE(lpa.action, lpg.action, '') = 'allow')
    GROUP BY f.asset_id
)
SELECT
    a.id,
    a.kind,
    a.connection_id,
    a.display_name,
    a.ref,
    a.default_branch,
    a.metadata_json,
    a.created_at,
    a.scan_schedule,
    ns.scan_id AS last_scan_id,
    ns.status AS last_scan_status,
    ns.finished_at AS last_scan_finished_at,
    CAST(COALESCE(os.open_critical, 0) AS INTEGER) AS open_critical,
    CAST(COALESCE(os.open_high, 0) AS INTEGER) AS open_high,
    CAST(COALESCE(os.open_medium, 0) AS INTEGER) AS open_medium,
    CAST(COALESCE(os.open_low, 0) AS INTEGER) AS open_low,
    CAST(COALESCE(os.open_unknown, 0) AS INTEGER) AS open_unknown
FROM assets a
LEFT JOIN newest_scan ns ON ns.asset_id = a.id
LEFT JOIN open_severity os ON os.asset_id = a.id
WHERE a.archived_at IS NULL
ORDER BY a.display_name, a.id;
