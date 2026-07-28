-- Migration: Fix .go.id TLD parsing for existing domains
-- Previously, .go.id domains were incorrectly parsed with TLD 'id' and base domain 'go.id'
-- This migration re-parses them correctly with TLD 'go.id'

-- Step 1: Create temporary table to store corrected domain mappings
CREATE TEMP TABLE go_id_fixes AS
WITH parsed_domains AS (
    SELECT 
        s.subdomain_id,
        s.full_domain_name,
        s.base_domain_id,
        -- Extract the correct base domain (everything after the subdomain part)
        CASE 
            -- If full_domain_name ends with .go.id, extract base domain correctly
            WHEN s.full_domain_name LIKE '%.go.id' THEN
                -- Count dots to determine subdomain vs base
                CASE 
                    -- Format: example.go.id (no subdomain, base is example.go.id)
                    WHEN (LENGTH(s.full_domain_name) - LENGTH(REPLACE(s.full_domain_name, '.', ''))) = 2 THEN
                        s.full_domain_name
                    -- Format: sub.example.go.id (subdomain is 'sub', base is example.go.id)
                    ELSE
                        SUBSTRING(s.full_domain_name FROM '\.([^.]+\.go\.id)$')
                END
            ELSE NULL
        END AS correct_base_domain,
        -- Extract subdomain part (everything before the base domain)
        CASE 
            WHEN s.full_domain_name LIKE '%.go.id' THEN
                CASE 
                    -- No subdomain (e.g., example.go.id)
                    WHEN (LENGTH(s.full_domain_name) - LENGTH(REPLACE(s.full_domain_name, '.', ''))) = 2 THEN
                        '@'
                    -- Has subdomain (e.g., www.example.go.id or sub1.sub2.example.go.id)
                    ELSE
                        -- Remove the base domain part (.go.id) and everything after the last dot before it
                        -- For "www.example.go.id", we want "www"
                        -- For "sub1.sub2.example.go.id", we want "sub1.sub2"
                        SUBSTRING(s.full_domain_name FROM '^(.+)\.[^.]+\.go\.id$')
                END
            ELSE NULL
        END AS correct_subdomain
    FROM subdomains s
    JOIN base_domains bd ON s.base_domain_id = bd.base_domain_id
    WHERE s.full_domain_name LIKE '%.go.id'
      AND bd.domain_name = 'go.id'
      AND bd.tld = 'id'
)
SELECT * FROM parsed_domains;

-- Step 2: Create or get correct base domains with TLD 'go.id'
INSERT INTO base_domains (domain_name, tld, last_seen)
SELECT DISTINCT correct_base_domain, 'go.id', NOW()
FROM go_id_fixes
WHERE correct_base_domain IS NOT NULL
ON CONFLICT (domain_name) DO UPDATE SET last_seen = NOW();

-- Step 3: Update subdomains to point to correct base_domain_id
UPDATE subdomains s
SET 
    base_domain_id = bd_new.base_domain_id,
    subdomain_name = CASE 
        WHEN f.correct_subdomain = '@' THEN '@'
        ELSE f.correct_subdomain
    END
FROM go_id_fixes f
JOIN base_domains bd_new ON bd_new.domain_name = f.correct_base_domain AND bd_new.tld = 'go.id'
WHERE s.subdomain_id = f.subdomain_id
  AND f.correct_base_domain IS NOT NULL;

-- Step 4: Clean up old base_domain 'go.id' if it has no subdomains left
DELETE FROM base_domains bd
WHERE bd.domain_name = 'go.id' 
  AND bd.tld = 'id'
  AND NOT EXISTS (
      SELECT 1 FROM subdomains s WHERE s.base_domain_id = bd.base_domain_id
  );

-- Note: The temp table will be automatically dropped at the end of the transaction

