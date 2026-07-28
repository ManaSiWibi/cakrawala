-- Add certificate column to services table
-- This stores the raw certificate (base64-encoded) for TLS/SSL connections
ALTER TABLE services ADD COLUMN IF NOT EXISTS certificate TEXT;

