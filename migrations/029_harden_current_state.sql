-- Migration: Harden canonical domains, DNS current-state history, and resolution state
--
-- Base-domain rows historically contained either the full registrable domain
-- (example.com) or only a suffix/label (com, go.id).  The subdomain's full
-- name is authoritative when it is available.  Rebuild the base-domain mapping
-- from that value, merge canonical duplicates, and move every subdomain before
-- restoring uniqueness.

CREATE TEMP TABLE IF NOT EXISTS _029_suffixes (
    suffix TEXT PRIMARY KEY
) ON COMMIT DROP;
TRUNCATE _029_suffixes;
INSERT INTO _029_suffixes (suffix)
VALUES
    ('id'), ('or.id'), ('co.id'), ('sch.id'), ('ac.id'), ('biz.id'),
    ('my.id'), ('web.id'), ('go.id'), ('net.id'), ('desa.id'), ('ponpes.id'),
    ('mil.id'), ('my'), ('com.my'), ('net.my'), ('org.my'), ('edu.my'),
    ('gov.my'), ('mil.my'), ('name.my'), ('biz.my'), ('coop.my'),
    ('uk'), ('co.uk'), ('com.uk'), ('org.uk'), ('net.uk'), ('gov.uk'),
    ('ac.uk'), ('sch.uk'), ('au'), ('com.au'), ('net.au'), ('org.au'),
    ('edu.au'), ('gov.au'), ('za'), ('co.za'), ('com.za'), ('org.za'),
    ('br'), ('com.br'), ('org.br'), ('com'), ('org'), ('net'), ('gov'),
    ('ac'), ('sch'), ('co')
ON CONFLICT (suffix) DO NOTHING;

-- Older installations used this name as either a constraint or a stand-alone
-- unique index. It must be removed while duplicate canonical rows are merged.
ALTER TABLE base_domains DROP CONSTRAINT IF EXISTS uq_base_domain_name;
DROP INDEX IF EXISTS uq_base_domain_name;

UPDATE base_domains
SET domain_name = lower(trim(both '.' FROM btrim(domain_name))),
    tld = lower(NULLIF(trim(both '.' FROM btrim(tld)), ''));

DROP TABLE IF EXISTS _029_subdomain_targets;
CREATE TEMP TABLE _029_subdomain_targets (
    subdomain_id BIGINT PRIMARY KEY,
    source_base_domain_id BIGINT NOT NULL,
    canonical_domain TEXT NOT NULL,
    canonical_tld TEXT NOT NULL
) ON COMMIT DROP;

-- Choose the longest known public suffix that matches the stored domain. This
-- handles both example.go.id/go.id and ordinary example.com/com legacy rows.
WITH normalized AS (
    SELECT s.subdomain_id, s.base_domain_id AS source_base_domain_id,
           lower(trim(both '.' FROM btrim(s.full_domain_name))) AS full_domain,
           b.domain_name, b.tld
    FROM subdomains s
    JOIN base_domains b ON b.base_domain_id = s.base_domain_id
), parsed AS (
    SELECT n.*, COALESCE(known.suffix, n.tld,
                         NULLIF(reverse(split_part(reverse(n.domain_name), '.', 1)), ''),
                         NULLIF(reverse(split_part(reverse(n.full_domain), '.', 1)), ''),
                         'unknown') AS canonical_tld
    FROM normalized n
    LEFT JOIN LATERAL (
        SELECT sf.suffix FROM _029_suffixes sf
        WHERE n.domain_name = sf.suffix OR n.domain_name LIKE '%.' || sf.suffix
        ORDER BY length(sf.suffix) DESC LIMIT 1
    ) known ON TRUE
), targets AS (
    SELECT p.subdomain_id, p.source_base_domain_id, p.canonical_tld,
           CASE
             WHEN p.full_domain <> '' AND p.full_domain LIKE '%.' || p.canonical_tld
                  AND length(p.full_domain) > length(p.canonical_tld) + 1
             THEN reverse(split_part(reverse(left(p.full_domain,
                       length(p.full_domain) - length(p.canonical_tld) - 1)), '.', 1))
                  || '.' || p.canonical_tld
             WHEN p.domain_name <> '' AND NOT EXISTS
                  (SELECT 1 FROM _029_suffixes sf WHERE sf.suffix = p.domain_name)
             THEN p.domain_name
             WHEN p.full_domain <> '' THEN p.full_domain
             ELSE 'unknown.' || p.canonical_tld
           END AS canonical_domain
    FROM parsed p
)
INSERT INTO _029_subdomain_targets
SELECT subdomain_id, source_base_domain_id, lower(canonical_domain), lower(canonical_tld)
FROM targets;

DROP TABLE IF EXISTS _029_base_targets;
CREATE TEMP TABLE _029_base_targets (
    domain_name TEXT PRIMARY KEY,
    tld TEXT NOT NULL,
    first_seen TIMESTAMPTZ,
    last_seen TIMESTAMPTZ
) ON COMMIT DROP;

WITH target_rows AS (
    SELECT st.canonical_domain AS domain_name, st.canonical_tld AS tld,
           b.first_seen, b.last_seen
    FROM _029_subdomain_targets st
    JOIN base_domains b ON b.base_domain_id = st.source_base_domain_id
    UNION ALL
    SELECT b.domain_name,
           COALESCE(known.suffix, b.tld,
                    NULLIF(reverse(split_part(reverse(b.domain_name), '.', 1)), ''),
                    'unknown'),
           b.first_seen, b.last_seen
    FROM base_domains b
    LEFT JOIN LATERAL (
        SELECT sf.suffix FROM _029_suffixes sf
        WHERE b.domain_name = sf.suffix OR b.domain_name LIKE '%.' || sf.suffix
        ORDER BY length(sf.suffix) DESC LIMIT 1
    ) known ON TRUE
    WHERE NOT EXISTS (SELECT 1 FROM _029_subdomain_targets st
                      WHERE st.source_base_domain_id = b.base_domain_id)
), grouped AS (
    SELECT lower(domain_name) AS domain_name, lower(tld) AS tld,
           min(first_seen) AS first_seen, max(last_seen) AS last_seen
    FROM target_rows
    WHERE domain_name IS NOT NULL AND domain_name <> ''
    GROUP BY lower(domain_name), lower(tld)
)
INSERT INTO _029_base_targets
SELECT domain_name, max(tld), min(first_seen), max(last_seen)
FROM grouped GROUP BY domain_name;

DROP TABLE IF EXISTS _029_base_ids;
CREATE TEMP TABLE _029_base_ids (
    domain_name TEXT PRIMARY KEY,
    base_domain_id BIGINT NOT NULL
) ON COMMIT DROP;
INSERT INTO _029_base_ids
SELECT t.domain_name, min(b.base_domain_id)
FROM _029_base_targets t JOIN base_domains b ON b.domain_name = t.domain_name
GROUP BY t.domain_name;

WITH inserted AS (
    INSERT INTO base_domains (domain_name, tld, first_seen, last_seen)
    SELECT t.domain_name, t.tld, t.first_seen, t.last_seen
    FROM _029_base_targets t LEFT JOIN _029_base_ids i USING (domain_name)
    WHERE i.domain_name IS NULL
    RETURNING base_domain_id, domain_name
)
INSERT INTO _029_base_ids SELECT domain_name, base_domain_id FROM inserted;

UPDATE base_domains b
SET domain_name = t.domain_name, tld = t.tld,
    first_seen = COALESCE(t.first_seen, b.first_seen),
    last_seen = COALESCE(t.last_seen, b.last_seen)
FROM _029_base_ids i JOIN _029_base_targets t USING (domain_name)
WHERE b.base_domain_id = i.base_domain_id;

-- Re-point all links before deleting duplicate base rows; ON DELETE CASCADE
-- therefore cannot discard subdomains during reconciliation.
UPDATE subdomains s
SET base_domain_id = i.base_domain_id
FROM _029_subdomain_targets st JOIN _029_base_ids i ON i.domain_name = st.canonical_domain
WHERE s.subdomain_id = st.subdomain_id;

DELETE FROM base_domains b
WHERE NOT EXISTS (SELECT 1 FROM _029_base_ids i WHERE i.base_domain_id = b.base_domain_id)
  AND NOT EXISTS (SELECT 1 FROM subdomains s WHERE s.base_domain_id = b.base_domain_id);

UPDATE base_domains
SET domain_name = lower(trim(both '.' FROM btrim(domain_name))),
    tld = lower(NULLIF(trim(both '.' FROM btrim(tld)), ''));
UPDATE base_domains SET tld = COALESCE(tld,
    NULLIF(reverse(split_part(reverse(domain_name), '.', 1)), ''), 'unknown')
WHERE tld IS NULL;
ALTER TABLE base_domains ALTER COLUMN tld SET NOT NULL;
DO $$
BEGIN
    IF NOT EXISTS (SELECT 1 FROM pg_constraint WHERE conrelid = 'base_domains'::regclass
                   AND conname = 'chk_base_domains_domain_name_lower') THEN
        ALTER TABLE base_domains ADD CONSTRAINT chk_base_domains_domain_name_lower
            CHECK (domain_name = lower(domain_name));
    END IF;
    IF NOT EXISTS (SELECT 1 FROM pg_constraint WHERE conrelid = 'base_domains'::regclass
                   AND conname = 'chk_base_domains_tld_lower') THEN
        ALTER TABLE base_domains ADD CONSTRAINT chk_base_domains_tld_lower
            CHECK (tld = lower(tld));
    END IF;
END $$;
ALTER TABLE base_domains ADD CONSTRAINT uq_base_domain_name UNIQUE (domain_name);

-- Existing DNS rows are active by definition. The partial identity index lets
-- inactive historical rows coexist with the one current row for an identity.
ALTER TABLE dns_records ADD COLUMN IF NOT EXISTS inactive_at TIMESTAMPTZ;
DELETE FROM dns_records d USING dns_records newer
WHERE d.record_id < newer.record_id AND d.inactive_at IS NULL AND newer.inactive_at IS NULL
  AND d.subdomain_id = newer.subdomain_id
  AND d.record_type IS NOT DISTINCT FROM newer.record_type
  AND COALESCE(d.record_target, '') = COALESCE(newer.record_target, '')
  AND COALESCE(d.host_id, -1) = COALESCE(newer.host_id, -1)
  AND COALESCE(d.record_priority, -1) = COALESCE(newer.record_priority, -1)
  AND COALESCE(d.txt_value, '') = COALESCE(newer.txt_value, '');
ALTER TABLE dns_records DROP CONSTRAINT IF EXISTS uq_dns_records_unique;
ALTER TABLE dns_records DROP CONSTRAINT IF EXISTS uq_subdomain_host_record;
DROP INDEX IF EXISTS uq_dns_records_unique;
DROP INDEX IF EXISTS uq_dns_records_active;
DROP INDEX IF EXISTS idx_dns_records_active_subdomain_id;
DROP INDEX IF EXISTS idx_dns_records_active_host_id;
CREATE UNIQUE INDEX uq_dns_records_active ON dns_records (
    subdomain_id, record_type, COALESCE(record_target, ''), COALESCE(host_id, -1),
    COALESCE(record_priority, -1), COALESCE(txt_value, '')
) WHERE inactive_at IS NULL;
CREATE INDEX idx_dns_records_active_subdomain_id ON dns_records (subdomain_id)
    WHERE inactive_at IS NULL;
CREATE INDEX idx_dns_records_active_host_id ON dns_records (host_id)
    WHERE inactive_at IS NULL;

ALTER TABLE subdomains ADD COLUMN IF NOT EXISTS last_resolution_at TIMESTAMPTZ;
ALTER TABLE subdomains ADD COLUMN IF NOT EXISTS last_resolution_success BOOLEAN;
ALTER TABLE subdomains ALTER COLUMN last_resolution_success SET DEFAULT FALSE;
WITH record_state AS (
    SELECT subdomain_id, max(last_resolved) AS latest_attempt,
           bool_or(inactive_at IS NULL) AS has_active
    FROM dns_records GROUP BY subdomain_id
)
UPDATE subdomains s
SET last_resolution_at = COALESCE(s.last_resolution_at, rs.latest_attempt),
    last_resolution_success = COALESCE(rs.has_active, FALSE),
    resolved = CASE WHEN rs.has_active THEN TRUE ELSE s.resolved END
FROM record_state rs WHERE s.subdomain_id = rs.subdomain_id;
UPDATE subdomains SET last_resolution_success = FALSE WHERE last_resolution_success IS NULL;
ALTER TABLE subdomains ALTER COLUMN last_resolution_success SET NOT NULL;

-- Keep existing protocol data usable while rejecting empty observations and
-- impossible service ports after backfill.
UPDATE dns_records SET record_type = upper(NULLIF(btrim(record_type), ''))
WHERE record_type IS NOT NULL;
UPDATE services SET protocol = lower(NULLIF(btrim(protocol), ''))
WHERE protocol IS NOT NULL;
DO $$
BEGIN
    IF NOT EXISTS (SELECT 1 FROM pg_constraint WHERE conrelid = 'dns_records'::regclass
                   AND conname = 'chk_dns_records_record_type_nonempty') THEN
        ALTER TABLE dns_records ADD CONSTRAINT chk_dns_records_record_type_nonempty
            CHECK (record_type IS NULL OR record_type <> '');
    END IF;
    IF NOT EXISTS (SELECT 1 FROM pg_constraint WHERE conrelid = 'services'::regclass
                   AND conname = 'chk_services_port_range') THEN
        ALTER TABLE services ADD CONSTRAINT chk_services_port_range
            CHECK (port BETWEEN 1 AND 65535);
    END IF;
    IF NOT EXISTS (SELECT 1 FROM pg_constraint WHERE conrelid = 'services'::regclass
                   AND conname = 'chk_services_protocol_nonempty_lower') THEN
        ALTER TABLE services ADD CONSTRAINT chk_services_protocol_nonempty_lower
            CHECK (protocol <> '' AND protocol = lower(protocol));
    END IF;
END $$;
