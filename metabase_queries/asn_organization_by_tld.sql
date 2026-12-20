-- Metabase Query: Top Organizations by TLD
-- Aggregates subdomains by organization for a specific TLD
-- Required parameter: tld (e.g., 'go.id')
-- Optional parameter: org (filter organization name)

WITH ranked AS (
  SELECT
    COALESCE(a.organization, 'Unknown') AS organization_name,
    COUNT(DISTINCT s.subdomain_id) AS total_domains,
    COUNT(DISTINCT bd.base_domain_id) AS root_domains,
    ROW_NUMBER() OVER (ORDER BY COUNT(DISTINCT s.subdomain_id) DESC) AS rn
  FROM public.base_domains bd
  JOIN public.subdomains s ON bd.base_domain_id = s.base_domain_id
  LEFT JOIN public.dns_records dr ON s.subdomain_id = dr.subdomain_id AND dr.inactive_at IS NULL
  LEFT JOIN public.hosts h ON dr.host_id = h.host_id
  LEFT JOIN public.asns a ON a.asn = h.asn
  WHERE bd.tld = {{tld}}
    AND s.resolved = TRUE
    [[AND a.organization ILIKE '%' || {{org}} || '%']]
  GROUP BY COALESCE(a.organization, 'Unknown')
)
SELECT
  organization_name AS "Organization",
  total_domains AS "Total Domains",
  root_domains AS "Root Domains",
  CASE WHEN organization_name = 'Other' THEN 1 ELSE 0 END AS sort_order
FROM ranked
WHERE rn <= 20
UNION ALL
SELECT
  'Other',
  SUM(total_domains),
  SUM(root_domains),
  1 AS sort_order
FROM ranked
WHERE rn > 20
ORDER BY sort_order ASC, "Total Domains" DESC;
