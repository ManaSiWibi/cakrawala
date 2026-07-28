-- Migration: Add continent column to hosts table
-- This column stores the continent code (e.g., "NA", "EU", "AS", "OC", "AF", "SA", "AN")

ALTER TABLE hosts ADD COLUMN IF NOT EXISTS continent_code CHAR(2);

-- Create index for fast continent lookups
CREATE INDEX IF NOT EXISTS idx_hosts_continent_code ON hosts(continent_code);

