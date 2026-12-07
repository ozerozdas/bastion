-- +goose Up
-- Name of the user rule pack that produced a SAST finding (#205). NULL for
-- bundled rules and every finding type that has no rule pack. The pack is
-- provenance only: it is deliberately excluded from the finding fingerprint,
-- so adding or renaming a pack never rewrites an existing finding.
ALTER TABLE findings ADD COLUMN rule_pack TEXT;

-- +goose Down
ALTER TABLE findings DROP COLUMN rule_pack;
