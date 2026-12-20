-- Metabase Query: MX Organizations Summary by Base Domain
-- Shows which organizations provide mail servers for each base domain
-- Required parameter: tld (e.g., 'go.id')
-- Optional parameter: org (filters by organization name)

SELECT
  bd.domain_name AS "Base Domain",
  a.organization AS "Organization",
  h.asn AS "ASN",
  h.country_code AS "Country",
  COUNT(DISTINCT dr.record_target) AS "MX Hosts",
  COUNT(DISTINCT s.subdomain_id) AS "Subdomains",
  MIN(dr.record_priority) AS "Highest Priority",
  MIN(dr.last_resolved) AS "First Seen",
  MAX(dr.last_resolved) AS "Last Seen"
FROM public.base_domains bd
JOIN public.subdomains s ON bd.base_domain_id = s.base_domain_id
JOIN public.dns_records dr ON s.subdomain_id = dr.subdomain_id AND dr.inactive_at IS NULL
LEFT JOIN public.hosts h ON dr.host_id = h.host_id
LEFT JOIN public.asns a ON a.asn = h.asn
WHERE bd.tld = {{tld}}
  AND dr.record_type = 'MX'
  AND a.organization IS NOT NULL
  AND a.organization <> ''
  [[AND a.organization ILIKE '%' || {{org}} || '%']]
GROUP BY
  bd.domain_name,
  a.organization,
  h.asn,
  h.country_code
ORDER BY
  "Base Domain",
  "Subdomains" DESC,
  "Organization";
