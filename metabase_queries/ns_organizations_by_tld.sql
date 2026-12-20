-- Metabase Query: Organizations by NS Records
-- Counts organizations used by nameservers for a given TLD
-- Required parameter: tld (e.g., 'go.id')
-- Optional parameter: org (filters by organization name)

SELECT
  COALESCE(a.organization, 'Unknown') AS "Organization",
  COUNT(DISTINCT dr.record_target) AS "Unique NS Hosts",
  COUNT(DISTINCT s.subdomain_id) AS "Domains Using This NS",
  COUNT(DISTINCT bd.base_domain_id) AS "Base Domains",
  COUNT(DISTINCT h.host_id) AS "Unique IPs",
  h.asn AS "ASN",
  h.country_code AS "Country",
  h.continent_code AS "Continent",
  MIN(dr.last_resolved) AS "First Seen",
  MAX(dr.last_resolved) AS "Last Seen"
FROM public.base_domains bd
JOIN public.subdomains s ON bd.base_domain_id = s.base_domain_id
JOIN public.dns_records dr ON s.subdomain_id = dr.subdomain_id AND dr.inactive_at IS NULL
LEFT JOIN public.hosts h ON dr.host_id = h.host_id
LEFT JOIN public.asns a ON a.asn = h.asn
WHERE bd.tld = {{tld}}
  AND dr.record_type = 'NS'
  AND a.organization IS NOT NULL
  AND a.organization <> ''
  [[AND a.organization ILIKE '%' || {{org}} || '%']]
GROUP BY
  COALESCE(a.organization, 'Unknown'),
  h.asn,
  h.country_code,
  h.continent_code
ORDER BY
  "Domains Using This NS" DESC,
  "Unique NS Hosts" DESC,
  "Organization";
