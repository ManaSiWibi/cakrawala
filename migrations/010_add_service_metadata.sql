-- Migration: Add http_status_code and metadata columns to services table
-- These columns store additional protocol-specific information

ALTER TABLE services ADD COLUMN IF NOT EXISTS http_status_code INT;
ALTER TABLE services ADD COLUMN IF NOT EXISTS metadata JSONB;

-- Add indexes for common queries
CREATE INDEX IF NOT EXISTS idx_services_http_status ON services(http_status_code);
CREATE INDEX IF NOT EXISTS idx_services_metadata ON services USING GIN(metadata);

