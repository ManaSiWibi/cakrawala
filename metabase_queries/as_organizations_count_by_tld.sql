-- Metabase: AS Organization counts by TLD and DNS record type
-- Y axis: AS Organization
-- X axis: Count (unique IPs/hosts under the selected TLD and DNS record type)
-- Parameters:
--   - tld (e.g., 'go.id')
--   - record_type (e.g., 'A', 'NS', 'MX')  -- Typically 'A' gives widest coverage; 'NS'/'MX' rely on resolved host_id
--
-- Notes:
-- - For NS/MX, counts include only entries where dns_records.host_id is present (resolved targets).
-- - Organization is taken from asns.organization (GeoIP enrichment).

WITH scoped AS (
  SELECT DISTINCT
    h.host_id,
    COALESCE(a.organization, 'Unknown') AS org,
    bd.tld
  FROM public.dns_records dr
  JOIN public.subdomains s ON s.subdomain_id = dr.subdomain_id
  JOIN public.base_domains bd ON bd.base_domain_id = s.base_domain_id
  JOIN public.hosts h ON h.host_id = dr.host_id
  LEFT JOIN public.asns a ON a.asn = h.asn
  WHERE dr.inactive_at IS NULL
    AND dr.host_id IS NOT NULL
    [[AND bd.tld = {{tld}}]]
    [[AND dr.record_type = {{record_type}}]]
)
SELECT
  org AS "AS Organization",
  COUNT(DISTINCT host_id) AS "Count"
FROM scoped
GROUP BY org
ORDER BY "Count" DESC, "AS Organization";
