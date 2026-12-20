-- Metabase Query: Total Domains by Organization
-- This query shows all organizations with their total domain counts and related statistics

SELECT
    a.organization AS "Organization",
    h.asn AS "ASN",
    COUNT(DISTINCT s.subdomain_id) AS "Total Domains",
    COUNT(DISTINCT bd.base_domain_id) AS "Base Domains",
    COUNT(DISTINCT h.host_id) AS "Unique IPs",
    COUNT(DISTINCT (host(h.ip_address) || ':' || srv.port::text || ':' || srv.protocol)) AS "Unique Services",
    COUNT(DISTINCT bd.tld) AS "Unique TLDs",
    MIN(h.first_seen) AS "First Seen",
    MAX(h.last_seen) AS "Last Seen"
FROM subdomains s
JOIN base_domains bd ON s.base_domain_id = bd.base_domain_id
JOIN dns_records dr ON s.subdomain_id = dr.subdomain_id AND dr.inactive_at IS NULL
JOIN hosts h ON dr.host_id = h.host_id
LEFT JOIN services srv ON h.host_id = srv.host_id AND srv.inactive_at IS NULL
LEFT JOIN public.asns a ON a.asn = h.asn
WHERE a.organization IS NOT NULL
  [[AND bd.tld = {{tld}}]]
  [[AND a.organization ILIKE '%' || {{organization}} || '%']]
GROUP BY a.organization, h.asn
ORDER BY "Total Domains" DESC, "Unique IPs" DESC, a.organization;
