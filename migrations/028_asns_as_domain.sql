-- Migration: Record the AS domain reported by IPinfo
--
-- The IPinfo MMDB carries an as_domain field alongside as_name (e.g. AS15169 is
-- "Google LLC" / "google.com"). The resolver was decoding the record into a
-- map[string]interface{} and reading only as_name, so as_domain was discarded.
--
-- It is an ASN-level attribute, exactly like organization, so it belongs on asns
-- rather than on hosts. Nullable: MaxMind GeoIP2 databases have no equivalent
-- field, and rows enriched before this migration have no value to backfill - the
-- column fills in as ASNs are re-seen on subsequent resolver runs.

ALTER TABLE asns ADD COLUMN IF NOT EXISTS as_domain VARCHAR(255);
