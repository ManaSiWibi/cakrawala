-- Preserve banner writes that exhaust bounded retries for replay/reconciliation.
CREATE TABLE IF NOT EXISTS grabber_ingest_failures (
    failure_id BIGSERIAL PRIMARY KEY,
    host_id BIGINT NOT NULL,
    port INT NOT NULL,
    protocol VARCHAR(10) NOT NULL,
    payload JSONB,
    error_message TEXT NOT NULL,
    attempts INT NOT NULL,
    failed_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

CREATE INDEX IF NOT EXISTS idx_grabber_ingest_failures_failed_at
    ON grabber_ingest_failures (failed_at DESC);
CREATE INDEX IF NOT EXISTS idx_grabber_ingest_failures_host_port
    ON grabber_ingest_failures (host_id, port);
