-- Migration: Normalize hosts.organization into a per-ASN lookup table
--
-- organization is an attribute of the ASN, not of the individual host, but it
-- was being stored redundantly on every hosts row. On production this is a
-- ~72:1 duplication ratio (269,615 hosts vs. 3,745 distinct ASNs / 3,606
-- distinct organizations). Centralizing it means a GeoIP re-enrichment only
-- has to update one row per ASN instead of every host under it, and keeps the
-- organization name consistent across all hosts sharing an ASN.
--
-- country_code/continent_code stay on hosts: those are per-IP geolocation
-- attributes (from the GeoIP city/ASN databases) and can legitimately differ
-- between hosts under the same ASN (e.g. multi-region cloud/CDN ASNs).
--
-- Guarded because a fresh install (schema.sql) already creates asns and the
-- hosts.asn -> asns.asn FK directly, with no organization column to migrate
-- from - only databases that predate this normalization have it to backfill.

CREATE TABLE IF NOT EXISTS asns (
    asn BIGINT PRIMARY KEY,
    organization VARCHAR(255),
    first_seen TIMESTAMP WITH TIME ZONE DEFAULT (NOW() AT TIME ZONE 'UTC'),
    last_seen TIMESTAMP WITH TIME ZONE DEFAULT (NOW() AT TIME ZONE 'UTC')
);

DO $$
BEGIN
    IF EXISTS (
        SELECT 1 FROM information_schema.columns
        WHERE table_name = 'hosts' AND column_name = 'organization'
    ) THEN
        -- Backfill one row per distinct ASN, picking the organization string
        -- from whichever host under that ASN was seen most recently (best
        -- chance of being the freshest/most accurate value if it was ever
        -- inconsistent across hosts).
        INSERT INTO asns (asn, organization, first_seen, last_seen)
        SELECT
            h.asn,
            (array_agg(h.organization ORDER BY h.last_seen DESC) FILTER (WHERE h.organization IS NOT NULL))[1],
            MIN(h.first_seen),
            MAX(h.last_seen)
        FROM hosts h
        WHERE h.asn IS NOT NULL
        GROUP BY h.asn
        ON CONFLICT (asn) DO NOTHING;

        ALTER TABLE hosts DROP COLUMN organization;
    END IF;
END $$;

DO $$
BEGIN
    IF NOT EXISTS (SELECT 1 FROM pg_constraint WHERE conname = 'fk_hosts_asn') THEN
        ALTER TABLE hosts ADD CONSTRAINT fk_hosts_asn FOREIGN KEY (asn) REFERENCES asns(asn);
    END IF;
END $$;
