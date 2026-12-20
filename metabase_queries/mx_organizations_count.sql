-- Metabase Query: MX Organizations Count
-- Counts organizations providing MX services for subdomains and base domains
-- Required parameter: tld (e.g., 'go.id')
-- Optional parameter: org (filters by organization name)

SELECT
  COALESCE(a.organization, 'Unknown') AS "Organization",
  h.asn AS "ASN",
  h.country_code AS "Country",
  h.continent_code AS "Continent",
  COUNT(DISTINCT s.subdomain_id) AS "Subdomains Using This MX",
  COUNT(DISTINCT bd.base_domain_id) AS "Base Domains Using This MX",
  COUNT(DISTINCT dr.record_target) AS "Unique MX Hosts",
  COUNT(DISTINCT h.host_id) AS "Unique IPs",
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
  COALESCE(a.organization, 'Unknown'),
  h.asn,
  h.country_code,
  h.continent_code
ORDER BY
  "Subdomains Using This MX" DESC,
  "Base Domains Using This MX" DESC,
  "Organization";
