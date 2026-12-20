-- Migration: Add service write generation for stale-result protection
--
-- Scanner and grabber persist asynchronously under one per-(host, port)
-- advisory lock, but a long-delayed older run can still overwrite a newer
-- result: both writers stamp NOW() at persistence time, so timestamps cannot
-- order observations. Every run (scanner invocation, grabber
-- processProtocol) instead claims one monotonically increasing sequence token
-- before it snapshots its targets, and every service write is conditional on
-- no newer token having been written for (host_id, port). Tokens are
-- allocated from a dedicated sequence at write time by the commands.

CREATE SEQUENCE service_write_generation_seq;

ALTER TABLE services ADD COLUMN IF NOT EXISTS write_generation BIGINT;

-- Legacy rows are older than every future allocation; a single 0 baseline
-- keeps the "any token beats any legacy row" invariant without a per-row
-- sequence value.
UPDATE services SET write_generation = 0 WHERE write_generation IS NULL;

ALTER TABLE services ALTER COLUMN write_generation SET DEFAULT 0;
ALTER TABLE services ALTER COLUMN write_generation SET NOT NULL;
ALTER TABLE services ADD CONSTRAINT chk_services_write_generation_nonneg
    CHECK (write_generation >= 0);

-- Keep the sequence above every allocated token: nextval returns max+1 when
-- rows exist, or 1 for an empty table (the sequence minimum).
SELECT setval('service_write_generation_seq',
    GREATEST(COALESCE((SELECT MAX(write_generation) FROM services), 0), 1),
    COALESCE((SELECT MAX(write_generation) FROM services), 0) >= 1);

-- Fast per-host/port staleness checks used by the conditional writers.
CREATE INDEX idx_services_host_port_generation ON services (host_id, port, write_generation DESC);