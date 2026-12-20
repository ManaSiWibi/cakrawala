-- Metabase Query: security.txt adoption by Base Domain (optimized)
-- Summarizes adoption across subdomains grouped by base domain.
-- Optional parameter: tld (e.g., 'go.id') to filter results
-- Performance approach:
-- - Pre-scope subdomains under each base domain
-- - Join once to active A-record hosts and web services; aggregate with bool_or

WITH subdomains_scoped AS (
  SELECT
    s.subdomain_id,
    s.full_domain_name,
    bd.base_domain_id,
    bd.domain_name AS base_domain,
    bd.tld
  FROM public.subdomains s
  JOIN public.base_domains bd ON bd.base_domain_id = s.base_domain_id
  [[WHERE bd.tld = {{tld}}]]
),
a_hosts AS (
  SELECT dr.subdomain_id, dr.host_id
  FROM public.dns_records dr
  WHERE dr.inactive_at IS NULL
    AND dr.record_type IN ('A', 'AAAA')
    AND dr.host_id IS NOT NULL
),
web_services AS (
  SELECT sv.host_id, sv.metadata
	FROM public.services sv
	WHERE sv.protocol IN ('http', 'https')
	  AND sv.inactive_at IS NULL
),
joined AS (
  SELECT
    ss.tld,
    ss.base_domain,
    ss.subdomain_id,
    (ws.metadata -> 'security_txt' ->> 'checked')::boolean AS checked,
    (ws.metadata -> 'security_txt' ->> 'found')::boolean AS adopted
  FROM subdomains_scoped ss
  LEFT JOIN a_hosts ah ON ah.subdomain_id = ss.subdomain_id
  LEFT JOIN web_services ws ON ws.host_id = ah.host_id
),
subdomain_rollup AS (
  SELECT
    j.tld,
    j.base_domain,
    j.subdomain_id,
    bool_or(COALESCE(j.checked, false)) AS checked,
    bool_or(COALESCE(j.adopted, false)) AS adopted
  FROM joined j
  GROUP BY j.tld, j.base_domain, j.subdomain_id
)
SELECT
  sr.tld AS "TLD",
  sr.base_domain AS "Base Domain",
  COUNT(*) AS "Total Subdomains",
  COUNT(*) FILTER (WHERE sr.checked) AS "Checked Subdomains",
  COUNT(*) FILTER (WHERE sr.adopted) AS "Adopted Subdomains",
  (COUNT(*) FILTER (WHERE sr.checked) > 0) AS "Domain Checked",
  (COUNT(*) FILTER (WHERE sr.adopted) > 0) AS "Domain Adopted",
  ROUND(
    CASE WHEN COUNT(*) FILTER (WHERE sr.checked) > 0
      THEN (COUNT(*) FILTER (WHERE sr.adopted))::numeric / (COUNT(*) FILTER (WHERE sr.checked))::numeric * 100
      ELSE 0
    END
  , 2) AS "Adoption Rate (%)"
FROM subdomain_rollup sr
GROUP BY sr.tld, sr.base_domain
ORDER BY "Domain Adopted" DESC, "Checked Subdomains" DESC, sr.base_domain;
