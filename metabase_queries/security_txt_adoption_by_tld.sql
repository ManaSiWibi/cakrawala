-- Metabase Query: security.txt adoption by TLD (optimized)
-- Summarizes adoption across domains grouped by TLD.
-- Optional parameter: tld (e.g., 'go.id') to filter results
-- Performance approach:
-- - Pre-scope subdomains and their active A-record hosts
-- - Join to web services once; aggregate with bool_or instead of scalar EXISTS per row

WITH scoped AS (
  SELECT
    s.subdomain_id,
    s.full_domain_name,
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
svc_security AS (
  SELECT sv.host_id, sv.metadata -> 'security_txt' AS sec
	FROM public.services sv
	WHERE sv.protocol IN ('http', 'https')
	  AND sv.inactive_at IS NULL
	  AND jsonb_exists(sv.metadata, 'security_txt')
),
joined AS (
  SELECT
    sc.tld,
    sc.full_domain_name,
    (ss.sec ->> 'checked')::boolean AS checked,
    (ss.sec ->> 'found')::boolean AS adopted
  FROM scoped sc
  LEFT JOIN a_hosts ah ON ah.subdomain_id = sc.subdomain_id
  LEFT JOIN svc_security ss ON ss.host_id = ah.host_id
),
domain_rollup AS (
  SELECT
    j.tld,
    j.full_domain_name,
    bool_or(COALESCE(j.checked, false)) AS checked,
    bool_or(COALESCE(j.adopted, false)) AS adopted
  FROM joined j
  GROUP BY j.tld, j.full_domain_name
)
SELECT
  sr.tld AS "TLD",
  COUNT(*) AS "Total Domains",
  COUNT(*) FILTER (WHERE sr.checked) AS "Checked Domains",
  COUNT(*) FILTER (WHERE sr.adopted) AS "Adopted Domains",
  ROUND(
    CASE WHEN COUNT(*) FILTER (WHERE sr.checked) > 0
      THEN (COUNT(*) FILTER (WHERE sr.adopted))::numeric / (COUNT(*) FILTER (WHERE sr.checked))::numeric * 100
      ELSE 0
    END
  , 2) AS "Adoption Rate (%)"
FROM domain_rollup sr
GROUP BY sr.tld
ORDER BY "Adopted Domains" DESC, "Checked Domains" DESC, sr.tld;
