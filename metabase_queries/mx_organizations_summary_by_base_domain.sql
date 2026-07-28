-- Metabase Query: MX Organizations Summary by Base Domain
-- Shows which organizations provide mail servers for each base domain
-- Required parameter: tld (e.g., 'go.id')
-- Optional parameter: org (filters by organization name)

SELECT
  bd.domain_name AS "Base Domain",
  h.organization AS "Organization",
  h.asn AS "ASN",
  h.country_code AS "Country",
  COUNT(DISTINCT dr.record_target) AS "MX Hosts",
  COUNT(DISTINCT s.subdomain_id) AS "Subdomains",
  MIN(dr.record_priority) AS "Highest Priority",
  MIN(dr.last_resolved) AS "First Seen",
  MAX(dr.last_resolved) AS "Last Seen"
FROM public.base_domains bd
JOIN public.subdomains s ON bd.base_domain_id = s.base_domain_id
JOIN public.dns_records dr ON s.subdomain_id = dr.subdomain_id
LEFT JOIN public.hosts h ON dr.host_id = h.host_id
WHERE bd.tld = '{{tld}}'
  AND dr.record_type = 'MX'
  AND h.organization IS NOT NULL
  AND h.organization <> ''
  [[AND h.organization ILIKE '%' || {{org}} || '%']]
GROUP BY
  bd.domain_name,
  h.organization,
  h.asn,
  h.country_code
ORDER BY
  "Base Domain",
  "Subdomains" DESC,
  "Organization";

