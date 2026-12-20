-- Migration: Admin job metadata
--
-- Records operator-started resolver/scanner/grabber runs. Only the validated
-- allowlisted parameters, lifecycle status, timestamps and exit code are kept;
-- process output and error text are intentionally never persisted.

CREATE TABLE IF NOT EXISTS admin_jobs (
    job_id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    job_type TEXT NOT NULL,
    parameters JSONB NOT NULL,
    status TEXT NOT NULL,
    started_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    finished_at TIMESTAMPTZ,
    exit_code INT,
    CONSTRAINT chk_admin_jobs_type CHECK (job_type IN ('resolver', 'scanner', 'grabber')),
    CONSTRAINT chk_admin_jobs_status CHECK (status IN ('running', 'cancelling', 'succeeded', 'failed', 'cancelled')),
    CONSTRAINT chk_admin_jobs_finished CHECK ((status IN ('running', 'cancelling')) = (finished_at IS NULL))
);

-- At most one active job at any time, enforced across API replicas.
CREATE UNIQUE INDEX IF NOT EXISTS uq_admin_jobs_single_active
    ON admin_jobs ((TRUE)) WHERE status IN ('running', 'cancelling');

CREATE INDEX IF NOT EXISTS idx_admin_jobs_started_at
    ON admin_jobs (started_at DESC);
