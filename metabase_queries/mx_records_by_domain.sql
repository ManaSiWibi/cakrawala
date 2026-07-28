-- Metabase Query: MX Records by Domain
-- Lists MX hostnames, resolved IPs, and enrichment details for a given TLD
-- Required parameter: tld (e.g., 'go.id')
-- Optional parameter: org (filters by organization name)

SELECT
  bd.domain_name AS "Base Domain",
  s.full_domain_name AS "Subdomain",
  dr.record_target AS "MX Host",
  dr.record_priority AS "MX Priority",
  h.ip_address AS "MX IP",
  h.organization AS "Organization",
  h.asn AS "ASN",
  h.country_code AS "Country",
  h.continent_code AS "Continent",
  MIN(dr.last_resolved) AS "First Seen",
  MAX(dr.last_resolved) AS "Last Seen"
FROM public.base_domains bd
JOIN public.subdomains s ON bd.base_domain_id = s.base_domain_id
JOIN public.dns_records dr ON s.subdomain_id = dr.subdomain_id
LEFT JOIN public.hosts h ON dr.host_id = h.host_id
WHERE bd.tld = '{{tld}}'
  AND dr.record_type = 'MX'
  [[AND h.organization ILIKE '%' || {{org}} || '%']]
ORDER BY
  "Base Domain",
  "Subdomain",
  "MX Priority",
  "MX Host";
