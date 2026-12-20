-- Metabase Query: Domains by Organization
-- Lists all domains (base domains and subdomains) for a specific organization
-- Required parameter: org (organization name, e.g., 'semarang')
-- Optional parameter: tld (filters by TLD)

SELECT
  bd.domain_name AS "Base Domain",
  bd.tld AS "TLD",
  s.full_domain_name AS "Full Domain",
  s.subdomain_name AS "Subdomain",
  h.ip_address AS "IP Address",
  a.organization AS "Organization",
  h.asn AS "ASN",
  h.country_code AS "Country",
  h.continent_code AS "Continent",
  s.first_seen AS "First Seen",
  s.last_seen AS "Last Seen",
  s.resolved AS "Resolved"
FROM public.base_domains bd
JOIN public.subdomains s ON bd.base_domain_id = s.base_domain_id
LEFT JOIN public.dns_records dr ON s.subdomain_id = dr.subdomain_id AND dr.inactive_at IS NULL
LEFT JOIN public.hosts h ON dr.host_id = h.host_id
LEFT JOIN public.asns a ON a.asn = h.asn
WHERE a.organization ILIKE '%' || {{org}} || '%'
  [[AND bd.tld = {{tld}}]]
GROUP BY
  bd.domain_name,
  bd.tld,
  s.full_domain_name,
  s.subdomain_name,
  h.ip_address,
  a.organization,
  h.asn,
  h.country_code,
  h.continent_code,
  s.first_seen,
  s.last_seen,
  s.resolved
ORDER BY
  "Base Domain",
  "Full Domain";
