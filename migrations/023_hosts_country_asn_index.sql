-- Migration: Composite index for combined country + ASN lookups
--
-- country:US asn:15169 style queries currently resolve via a BitmapAnd of the
-- separate idx_hosts_country_code and idx_hosts_asn indexes. Cheap at today's
-- ~270k hosts, but a single composite index scan is cheaper and will matter
-- more as hosts grows. The single-column indexes stay, since country: and
-- asn: are also each used alone.

CREATE INDEX IF NOT EXISTS idx_hosts_country_asn ON hosts(country_code, asn);
