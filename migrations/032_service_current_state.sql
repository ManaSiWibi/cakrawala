-- Track whether a service is part of the latest successful scanner snapshot.
-- Positive observations reactivate rows; reconciliation marks absent ports
-- inactive only after a complete scan.
ALTER TABLE services ADD COLUMN IF NOT EXISTS inactive_at TIMESTAMPTZ;

CREATE INDEX IF NOT EXISTS idx_services_active_last_seen
    ON services (last_seen DESC, service_id DESC) WHERE inactive_at IS NULL;
CREATE INDEX IF NOT EXISTS idx_services_active_host_port
    ON services (host_id, port) WHERE inactive_at IS NULL;
