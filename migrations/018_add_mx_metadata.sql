-- Migration: Extend dns_records for MX/NS/TXT metadata
-- Adds columns to store target hosts, priorities, and TXT values
-- Allows host_id to be NULL for records without resolved IPs

ALTER TABLE dns_records
    ADD COLUMN IF NOT EXISTS record_target TEXT;

ALTER TABLE dns_records
    ADD COLUMN IF NOT EXISTS record_priority INT;

ALTER TABLE dns_records
    ADD COLUMN IF NOT EXISTS txt_value TEXT;

ALTER TABLE dns_records
    ALTER COLUMN host_id DROP NOT NULL;

ALTER TABLE dns_records
    DROP CONSTRAINT IF EXISTS uq_subdomain_host_record;

ALTER TABLE dns_records
    DROP CONSTRAINT IF EXISTS uq_dns_records_unique;

ALTER TABLE dns_records
    ADD CONSTRAINT uq_dns_records_unique UNIQUE (subdomain_id, record_type, record_target, host_id, record_priority, txt_value);
