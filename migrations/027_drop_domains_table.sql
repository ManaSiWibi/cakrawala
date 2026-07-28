-- Migration: Drop unused 'domains' table
--
-- domains was superseded by base_domains/subdomains but never removed. It has
-- 0 rows in production and 0 references anywhere in the Go code (confirmed
-- via grep for "FROM domains"/"INTO domains"/etc. and for models.Domain,
-- which is likewise unused). schema.sql's own comment already called it
-- "kept for historical reference but is not used by the application."

DROP TABLE IF EXISTS domains;
