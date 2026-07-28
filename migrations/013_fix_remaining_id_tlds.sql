-- Migration: Fix remaining Indonesian TLD parsing for existing domains
-- This migration fixes .desa.id, .ponpes.id, and .mil.id domains
-- that were incorrectly parsed with TLD 'id' and base domain like 'desa.id'
-- Note: .net.id domains are already correctly parsed, so they're skipped

-- Fix .desa.id domains
CREATE TEMP TABLE desa_id_fixes AS
WITH parsed_domains AS (
    SELECT 
        s.subdomain_id,
        s.full_domain_name,
        s.base_domain_id,
        -- Extract the correct base domain
        CASE 
            WHEN s.full_domain_name LIKE '%.desa.id' THEN
                CASE 
                    -- Format: example.desa.id (no subdomain)
                    WHEN (LENGTH(s.full_domain_name) - LENGTH(REPLACE(s.full_domain_name, '.', ''))) = 2 THEN
                        s.full_domain_name
                    -- Format: sub.example.desa.id (has subdomain)
                    ELSE
                        SUBSTRING(s.full_domain_name FROM '\.([^.]+\.desa\.id)$')
                END
            ELSE NULL
        END AS correct_base_domain,
        -- Extract subdomain part
        CASE 
            WHEN s.full_domain_name LIKE '%.desa.id' THEN
                CASE 
                    WHEN (LENGTH(s.full_domain_name) - LENGTH(REPLACE(s.full_domain_name, '.', ''))) = 2 THEN
                        '@'
                    ELSE
                        SUBSTRING(s.full_domain_name FROM '^(.+)\.[^.]+\.desa\.id$')
                END
            ELSE NULL
        END AS correct_subdomain
    FROM subdomains s
    JOIN base_domains bd ON s.base_domain_id = bd.base_domain_id
    WHERE s.full_domain_name LIKE '%.desa.id'
      AND bd.domain_name = 'desa.id'
      AND bd.tld = 'id'
)
SELECT * FROM parsed_domains;

INSERT INTO base_domains (domain_name, tld, last_seen)
SELECT DISTINCT correct_base_domain, 'desa.id', NOW()
FROM desa_id_fixes
WHERE correct_base_domain IS NOT NULL
ON CONFLICT (domain_name) DO UPDATE SET last_seen = NOW();

UPDATE subdomains s
SET 
    base_domain_id = bd_new.base_domain_id,
    subdomain_name = CASE 
        WHEN f.correct_subdomain = '@' THEN '@'
        ELSE f.correct_subdomain
    END
FROM desa_id_fixes f
JOIN base_domains bd_new ON bd_new.domain_name = f.correct_base_domain AND bd_new.tld = 'desa.id'
WHERE s.subdomain_id = f.subdomain_id
  AND f.correct_base_domain IS NOT NULL;

DELETE FROM base_domains bd
WHERE bd.domain_name = 'desa.id' 
  AND bd.tld = 'id'
  AND NOT EXISTS (
      SELECT 1 FROM subdomains s WHERE s.base_domain_id = bd.base_domain_id
  );

DROP TABLE desa_id_fixes;

-- Fix .ponpes.id domains
CREATE TEMP TABLE ponpes_id_fixes AS
WITH parsed_domains AS (
    SELECT 
        s.subdomain_id,
        s.full_domain_name,
        s.base_domain_id,
        CASE 
            WHEN s.full_domain_name LIKE '%.ponpes.id' THEN
                CASE 
                    WHEN (LENGTH(s.full_domain_name) - LENGTH(REPLACE(s.full_domain_name, '.', ''))) = 2 THEN
                        s.full_domain_name
                    ELSE
                        SUBSTRING(s.full_domain_name FROM '\.([^.]+\.ponpes\.id)$')
                END
            ELSE NULL
        END AS correct_base_domain,
        CASE 
            WHEN s.full_domain_name LIKE '%.ponpes.id' THEN
                CASE 
                    WHEN (LENGTH(s.full_domain_name) - LENGTH(REPLACE(s.full_domain_name, '.', ''))) = 2 THEN
                        '@'
                    ELSE
                        SUBSTRING(s.full_domain_name FROM '^(.+)\.[^.]+\.ponpes\.id$')
                END
            ELSE NULL
        END AS correct_subdomain
    FROM subdomains s
    JOIN base_domains bd ON s.base_domain_id = bd.base_domain_id
    WHERE s.full_domain_name LIKE '%.ponpes.id'
      AND bd.domain_name = 'ponpes.id'
      AND bd.tld = 'id'
)
SELECT * FROM parsed_domains;

INSERT INTO base_domains (domain_name, tld, last_seen)
SELECT DISTINCT correct_base_domain, 'ponpes.id', NOW()
FROM ponpes_id_fixes
WHERE correct_base_domain IS NOT NULL
ON CONFLICT (domain_name) DO UPDATE SET last_seen = NOW();

UPDATE subdomains s
SET 
    base_domain_id = bd_new.base_domain_id,
    subdomain_name = CASE 
        WHEN f.correct_subdomain = '@' THEN '@'
        ELSE f.correct_subdomain
    END
FROM ponpes_id_fixes f
JOIN base_domains bd_new ON bd_new.domain_name = f.correct_base_domain AND bd_new.tld = 'ponpes.id'
WHERE s.subdomain_id = f.subdomain_id
  AND f.correct_base_domain IS NOT NULL;

DELETE FROM base_domains bd
WHERE bd.domain_name = 'ponpes.id' 
  AND bd.tld = 'id'
  AND NOT EXISTS (
      SELECT 1 FROM subdomains s WHERE s.base_domain_id = bd.base_domain_id
  );

DROP TABLE ponpes_id_fixes;

-- Fix .mil.id domains
CREATE TEMP TABLE mil_id_fixes AS
WITH parsed_domains AS (
    SELECT 
        s.subdomain_id,
        s.full_domain_name,
        s.base_domain_id,
        CASE 
            WHEN s.full_domain_name LIKE '%.mil.id' THEN
                CASE 
                    WHEN (LENGTH(s.full_domain_name) - LENGTH(REPLACE(s.full_domain_name, '.', ''))) = 2 THEN
                        s.full_domain_name
                    ELSE
                        SUBSTRING(s.full_domain_name FROM '\.([^.]+\.mil\.id)$')
                END
            ELSE NULL
        END AS correct_base_domain,
        CASE 
            WHEN s.full_domain_name LIKE '%.mil.id' THEN
                CASE 
                    WHEN (LENGTH(s.full_domain_name) - LENGTH(REPLACE(s.full_domain_name, '.', ''))) = 2 THEN
                        '@'
                    ELSE
                        SUBSTRING(s.full_domain_name FROM '^(.+)\.[^.]+\.mil\.id$')
                END
            ELSE NULL
        END AS correct_subdomain
    FROM subdomains s
    JOIN base_domains bd ON s.base_domain_id = bd.base_domain_id
    WHERE s.full_domain_name LIKE '%.mil.id'
      AND bd.domain_name = 'mil.id'
      AND bd.tld = 'id'
)
SELECT * FROM parsed_domains;

INSERT INTO base_domains (domain_name, tld, last_seen)
SELECT DISTINCT correct_base_domain, 'mil.id', NOW()
FROM mil_id_fixes
WHERE correct_base_domain IS NOT NULL
ON CONFLICT (domain_name) DO UPDATE SET last_seen = NOW();

UPDATE subdomains s
SET 
    base_domain_id = bd_new.base_domain_id,
    subdomain_name = CASE 
        WHEN f.correct_subdomain = '@' THEN '@'
        ELSE f.correct_subdomain
    END
FROM mil_id_fixes f
JOIN base_domains bd_new ON bd_new.domain_name = f.correct_base_domain AND bd_new.tld = 'mil.id'
WHERE s.subdomain_id = f.subdomain_id
  AND f.correct_base_domain IS NOT NULL;

DELETE FROM base_domains bd
WHERE bd.domain_name = 'mil.id' 
  AND bd.tld = 'id'
  AND NOT EXISTS (
      SELECT 1 FROM subdomains s WHERE s.base_domain_id = bd.base_domain_id
  );

DROP TABLE mil_id_fixes;
