-- Migration: Add resolved flag to subdomains table
-- This flag tracks whether a domain has successfully resolved to IP addresses

ALTER TABLE subdomains ADD COLUMN IF NOT EXISTS resolved BOOLEAN DEFAULT TRUE;

-- Update existing records: if a subdomain has no DNS records, mark as unresolved
UPDATE subdomains s
SET resolved = FALSE
WHERE NOT EXISTS (
    SELECT 1 FROM dns_records dr WHERE dr.subdomain_id = s.subdomain_id
);

-- Add index for filtering unresolved domains
CREATE INDEX IF NOT EXISTS idx_subdomains_resolved ON subdomains(resolved);

