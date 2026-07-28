-- Migration: Fix dns_records uniqueness to correctly dedupe NULL-containing rows
--
-- Postgres treats NULL as distinct from NULL for UNIQUE constraint purposes, so the
-- existing uq_dns_records_unique constraint (subdomain_id, record_type, record_target,
-- host_id, record_priority, txt_value) never matches on ON CONFLICT for rows where any
-- of host_id, record_priority, or txt_value is NULL. That is exactly the shape of TXT
-- records and NS/MX records without a resolved IP (host_id IS NULL). Every re-run of the
-- resolver against the same domain therefore inserted a brand-new duplicate row instead
-- of updating last_resolved on the existing one, causing unbounded growth of dns_records.
--
-- Fix: replace the plain UNIQUE constraint with a UNIQUE index over COALESCE'd
-- expressions so NULLs compare equal to themselves, and remove any duplicates that
-- already violate the corrected rule (keeping the most recently resolved row).

-- Remove existing duplicates that would violate the corrected uniqueness rule.
DELETE FROM dns_records d
USING dns_records d2
WHERE d.record_id < d2.record_id
  AND d.subdomain_id = d2.subdomain_id
  AND d.record_type = d2.record_type
  AND COALESCE(d.record_target, '') = COALESCE(d2.record_target, '')
  AND COALESCE(d.host_id, -1) = COALESCE(d2.host_id, -1)
  AND COALESCE(d.record_priority, -1) = COALESCE(d2.record_priority, -1)
  AND COALESCE(d.txt_value, '') = COALESCE(d2.txt_value, '');

-- uq_dns_records_unique may currently be a table constraint (original schema.sql)
-- or a bare unique index (018_add_mx_metadata.sql) with the old, non-COALESCE
-- definition. DROP CONSTRAINT only removes the former; DROP INDEX is needed to
-- replace the latter, since CREATE ... IF NOT EXISTS below would otherwise no-op
-- against a same-named index that has the wrong (pre-fix) column list.
ALTER TABLE dns_records
    DROP CONSTRAINT IF EXISTS uq_dns_records_unique;

DROP INDEX IF EXISTS uq_dns_records_unique;

CREATE UNIQUE INDEX IF NOT EXISTS uq_dns_records_unique ON dns_records (
    subdomain_id,
    record_type,
    COALESCE(record_target, ''),
    COALESCE(host_id, -1),
    COALESCE(record_priority, -1),
    COALESCE(txt_value, '')
);
