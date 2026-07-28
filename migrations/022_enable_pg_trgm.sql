-- Migration: Trigram indexes for ILIKE '%value%' search fields
--
-- internal/query/parser.go builds `col ILIKE '%value%'` for software, version,
-- and city (BuildSQL, e.g. `s.software ILIKE $N`). A leading wildcard can never
-- use a plain btree index (idx_services_software, idx_services_software_version
-- can only accelerate prefix matches), so these searches always fall back to a
-- sequential scan - fine at today's row counts, but services/hosts will keep
-- growing as the grabber/resolver catch up. GIN trigram indexes make ILIKE
-- '%value%' index-accelerated.

CREATE EXTENSION IF NOT EXISTS pg_trgm;

CREATE INDEX IF NOT EXISTS idx_services_software_trgm ON services USING GIN (software gin_trgm_ops);
CREATE INDEX IF NOT EXISTS idx_services_version_trgm ON services USING GIN (version gin_trgm_ops);
CREATE INDEX IF NOT EXISTS idx_hosts_city_trgm ON hosts USING GIN (city gin_trgm_ops);
