-- Metabase Query: List Available TLDs
-- This query lists all available TLDs in the database with domain counts
-- Useful for creating dropdown options in Metabase

SELECT
    bd.tld AS "TLD",
    COUNT(DISTINCT bd.base_domain_id) AS "Base Domains",
    COUNT(DISTINCT s.subdomain_id) AS "Total Domains",
    COUNT(DISTINCT h.host_id) AS "Unique IPs",
    COUNT(DISTINCT h.asn) AS "Unique ASNs"
FROM base_domains bd
LEFT JOIN subdomains s ON bd.base_domain_id = s.base_domain_id
LEFT JOIN dns_records dr ON s.subdomain_id = dr.subdomain_id AND dr.inactive_at IS NULL
LEFT JOIN hosts h ON dr.host_id = h.host_id
LEFT JOIN asns a ON a.asn = h.asn
WHERE bd.tld LIKE '%.id' OR bd.tld = 'id'
GROUP BY bd.tld
ORDER BY "Total Domains" DESC, bd.tld;
