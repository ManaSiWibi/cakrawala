-- Migration: Durable scanner failure sink
--
-- Scanner batch statements that exhaust their bounded retries previously only
-- logged a terminal failure and were dropped. Recording them in a durable
-- table preserves the audit trail and lets operators reconcile or replay
-- failures without changing scanner behavior.

CREATE TABLE IF NOT EXISTS scanner_ingest_failures (
    failure_id BIGSERIAL PRIMARY KEY,
    host_id BIGINT NOT NULL,
    port INT NOT NULL,
    protocol VARCHAR(10) NOT NULL DEFAULT 'tcp',
    reason TEXT NOT NULL,
    error_message TEXT NOT NULL,
    attempts INT NOT NULL DEFAULT 0,
    failed_at TIMESTAMPTZ NOT NULL DEFAULT (NOW() AT TIME ZONE 'UTC')
);

CREATE INDEX IF NOT EXISTS idx_scanner_ingest_failures_failed_at
    ON scanner_ingest_failures (failed_at DESC);
CREATE INDEX IF NOT EXISTS idx_scanner_ingest_failures_host_port
    ON scanner_ingest_failures (host_id, port);