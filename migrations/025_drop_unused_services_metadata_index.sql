-- Migration: Drop unused GIN index on services.metadata
--
-- idx_services_metadata (GIN over the metadata JSONB column) has never been
-- queried by any code path (checked internal/query and cmd/api) - it's pure
-- write amplification on every banner grab. The metadata column itself stays
-- (grabber still writes security.txt hashes etc. into it); only the unused
-- index is removed. Re-add it if a metadata containment filter is ever wired
-- into the query parser.

DROP INDEX IF EXISTS idx_services_metadata;
