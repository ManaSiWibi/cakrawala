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
  a.organization AS "Organization",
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
  AND dr.record_type = 'MX'
  [[AND a.organization ILIKE '%' || {{org}} || '%']]
GROUP BY
  bd.domain_name,
  s.full_domain_name,
  dr.record_target,
  dr.record_priority,
  h.ip_address,
  a.organization,
  h.asn,
  h.country_code,
  h.continent_code
ORDER BY
  "Base Domain",
  "Subdomain",
  "MX Priority",
  "MX Host";
