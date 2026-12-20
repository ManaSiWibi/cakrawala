-- Metabase Query: Detailed Domains by Organization
-- This query shows all domains with their organization details

SELECT
    s.full_domain_name AS "Domain",
    bd.tld AS "TLD",
    h.ip_address AS "IP Address",
    a.organization AS "Organization",
    h.asn AS "ASN",
    h.country_code AS "Country",
    h.city AS "City",
    srv.port AS "Port",
    srv.protocol AS "Protocol",
    srv.software AS "Software",
    srv.version AS "Version",
    s.last_seen AS "Domain Last Seen",
    h.last_seen AS "IP Last Seen",
    srv.last_seen AS "Service Last Seen"
FROM subdomains s
JOIN base_domains bd ON s.base_domain_id = bd.base_domain_id
JOIN dns_records dr ON s.subdomain_id = dr.subdomain_id AND dr.inactive_at IS NULL
JOIN hosts h ON dr.host_id = h.host_id
LEFT JOIN services srv ON h.host_id = srv.host_id AND srv.inactive_at IS NULL
LEFT JOIN public.asns a ON a.asn = h.asn
WHERE a.organization IS NOT NULL
  [[AND bd.tld = {{tld}}]]
  [[AND a.organization ILIKE '%' || {{organization}} || '%']]
ORDER BY a.organization, h.asn, s.full_domain_name, h.ip_address, srv.port;
