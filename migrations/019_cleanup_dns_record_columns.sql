-- Migration: Cleanup legacy MX columns in dns_records
-- Copies data into the unified record_target/record_priority fields and drops mx_host/mx_priority

-- Populate record_target and record_priority for existing MX records.
-- Guarded because a fresh install (schema.sql) never creates mx_host/mx_priority
-- in the first place - only databases that predate the record_target/priority
-- columns have them to migrate from.
DO $$
BEGIN
    IF EXISTS (
        SELECT 1 FROM information_schema.columns
        WHERE table_name = 'dns_records' AND column_name = 'mx_host'
    ) THEN
        UPDATE dns_records
        SET
            record_target = COALESCE(NULLIF(mx_host, ''), record_target),
            record_priority = COALESCE(record_priority, mx_priority)
        WHERE record_type = 'MX';
    END IF;
END $$;

-- Normalize empty strings to NULL for record_target and txt_value
UPDATE dns_records
SET
    record_target = NULLIF(record_target, ''),
    txt_value = NULLIF(txt_value, '')
WHERE record_target = '' OR txt_value = '';

-- Drop legacy MX columns now that data has been migrated
ALTER TABLE dns_records
    DROP COLUMN IF EXISTS mx_host;

ALTER TABLE dns_records
    DROP COLUMN IF EXISTS mx_priority;
