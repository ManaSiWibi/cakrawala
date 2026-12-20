-- Metabase Query: Detailed ASN and Organization by ccTLD
-- This query shows all domains, IPs, and services for each ASN/Organization combination

WITH params AS (
    SELECT {{tld}}::text AS tld_filter, {{asn}}::bigint AS asn_filter
)
SELECT
    s.full_domain_name AS "Domain",
    h.ip_address AS "IP Address",
    h.asn AS "ASN",
    a.organization AS "Organization",
    h.country_code AS "Country",
    h.city AS "City",
    srv.port AS "Port",
    srv.protocol AS "Protocol",
    srv.software AS "Software",
    srv.version AS "Version",
    s.last_seen AS "Domain Last Seen",
    h.last_seen AS "IP Last Seen",
    srv.last_seen AS "Service Last Seen"
FROM params p
CROSS JOIN base_domains bd
JOIN subdomains s ON bd.base_domain_id = s.base_domain_id
JOIN dns_records dr ON s.subdomain_id = dr.subdomain_id AND dr.inactive_at IS NULL
JOIN hosts h ON dr.host_id = h.host_id
LEFT JOIN asns a ON a.asn = h.asn
LEFT JOIN services srv ON h.host_id = srv.host_id AND srv.inactive_at IS NULL
WHERE bd.tld = p.tld_filter
  AND (p.asn_filter IS NULL OR h.asn = p.asn_filter)
ORDER BY a.organization, h.asn, s.full_domain_name, h.ip_address, srv.port;
