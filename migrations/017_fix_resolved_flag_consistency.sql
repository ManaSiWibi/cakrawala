-- Migration: Fix resolved flag consistency
-- Ensures that subdomains with DNS records are marked as resolved = TRUE
-- This fixes the issue where subdomains with resolved = FALSE still have organization data

-- Update subdomains that have DNS records but are marked as unresolved
UPDATE subdomains s
SET resolved = TRUE
WHERE s.resolved = FALSE
  AND EXISTS (
    SELECT 1 FROM dns_records dr WHERE dr.subdomain_id = s.subdomain_id
  );

-- Add a comment explaining the resolved flag logic
COMMENT ON COLUMN subdomains.resolved IS 'TRUE if the subdomain has DNS records (has resolved to IP addresses), FALSE otherwise. This flag should always match the existence of DNS records.';

