-- name: UpsertFixPlanVerification :exec
INSERT INTO fix_plan_verifications (
    asset_id,
    ecosystem,
    package,
    target,
    pull_number,
    head_sha,
    base_scan_id,
    scan_id,
    promised_fingerprints,
    created_at
)
VALUES (
    sqlc.arg(asset_id),
    sqlc.arg(ecosystem),
    sqlc.arg(package),
    sqlc.arg(target),
    sqlc.arg(pull_number),
    sqlc.arg(head_sha),
    sqlc.arg(base_scan_id),
    sqlc.arg(scan_id),
    sqlc.arg(promised_fingerprints),
    sqlc.arg(created_at)
)
ON CONFLICT (asset_id, ecosystem, package, target) DO UPDATE SET
    pull_number = excluded.pull_number,
    head_sha = excluded.head_sha,
    base_scan_id = excluded.base_scan_id,
    scan_id = excluded.scan_id,
    promised_fingerprints = excluded.promised_fingerprints,
    created_at = excluded.created_at;

-- name: ListFixPlanVerifications :many
-- Every verification of one asset with the status of the scan it runs, so the
-- fix plan shows "verifying" until the job finishes. One row per step.
SELECT
    v.id,
    v.asset_id,
    v.ecosystem,
    v.package,
    v.target,
    v.pull_number,
    v.head_sha,
    v.base_scan_id,
    v.scan_id,
    v.promised_fingerprints,
    v.created_at,
    s.status AS scan_status,
    s.error AS scan_error,
    EXISTS (
        SELECT 1 FROM scanner_runs sr
        WHERE sr.scan_id = v.scan_id AND sr.status = 'failed'
    ) AS scan_partial
FROM fix_plan_verifications v
JOIN scans s ON s.id = v.scan_id
WHERE v.asset_id = sqlc.arg(asset_id)
ORDER BY v.id;

-- name: DeleteFixPlanVerification :exec
-- A pull request closed without merging is forgotten, and so is the
-- verification that belonged to it.
DELETE FROM fix_plan_verifications
WHERE asset_id = sqlc.arg(asset_id)
  AND ecosystem = sqlc.arg(ecosystem)
  AND package = sqlc.arg(package)
  AND target = sqlc.arg(target);
