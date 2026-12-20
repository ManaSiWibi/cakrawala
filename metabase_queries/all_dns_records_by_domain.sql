-- Metabase Query: All DNS Records by Domain
-- Lists all DNS record types (A, MX, NS, TXT) with enrichment for a given TLD
-- Required parameter: tld (e.g., 'go.id')
-- Optional parameter: record_type (filters by record type: A, MX, NS, TXT)
-- Optional parameter: org (filters by organization name)

SELECT DISTINCT
  bd.domain_name AS "Base Domain",
  s.full_domain_name AS "Subdomain",
  dr.record_type AS "Record Type",
  dr.record_target AS "Target/Host",
  dr.record_priority AS "Priority",
  dr.txt_value AS "TXT Value",
  a.organization AS "Organization",
  h.asn AS "ASN",
  h.country_code AS "Country",
  h.continent_code AS "Continent",
  dr.last_resolved AS "Last Resolved"
FROM public.base_domains bd
JOIN public.subdomains s ON bd.base_domain_id = s.base_domain_id
JOIN public.dns_records dr ON s.subdomain_id = dr.subdomain_id AND dr.inactive_at IS NULL
LEFT JOIN public.hosts h ON dr.host_id = h.host_id
LEFT JOIN public.asns a ON a.asn = h.asn
WHERE bd.tld = {{tld}}
  [[AND dr.record_type = {{record_type}}]]
  [[AND a.organization ILIKE '%' || {{org}} || '%']]
ORDER BY
  "Base Domain",
  "Subdomain",
  "Record Type",
  "Priority" NULLS LAST,
  "Target/Host";

