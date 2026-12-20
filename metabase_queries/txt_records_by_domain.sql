-- Metabase Query: TXT Records by Domain
-- Lists TXT record values for a given TLD
-- Required parameter: tld (e.g., 'go.id')
-- Optional parameter: txt_filter (filters TXT record content)

SELECT
  bd.domain_name AS "Base Domain",
  s.full_domain_name AS "Subdomain",
  dr.txt_value AS "TXT Value",
  MIN(dr.last_resolved) AS "First Seen",
  MAX(dr.last_resolved) AS "Last Seen"
FROM public.base_domains bd
JOIN public.subdomains s ON bd.base_domain_id = s.base_domain_id
JOIN public.dns_records dr ON s.subdomain_id = dr.subdomain_id AND dr.inactive_at IS NULL
WHERE bd.tld = {{tld}}
  AND dr.record_type = 'TXT'
  AND dr.txt_value IS NOT NULL
  [[AND dr.txt_value ILIKE '%' || {{txt_filter}} || '%']]
GROUP BY
  bd.domain_name,
  s.full_domain_name,
  dr.txt_value
ORDER BY
  "Base Domain",
  "Subdomain",
  "TXT Value";

