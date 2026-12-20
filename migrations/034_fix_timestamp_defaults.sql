-- TIMESTAMPTZ already represents an absolute instant. Converting NOW() to a
-- timezone-less UTC timestamp before assignment shifts values whenever the
-- connection timezone is not UTC; use NOW() directly.
ALTER TABLE asns ALTER COLUMN first_seen SET DEFAULT NOW();
ALTER TABLE asns ALTER COLUMN last_seen SET DEFAULT NOW();
ALTER TABLE hosts ALTER COLUMN first_seen SET DEFAULT NOW();
ALTER TABLE hosts ALTER COLUMN last_seen SET DEFAULT NOW();
ALTER TABLE base_domains ALTER COLUMN first_seen SET DEFAULT NOW();
ALTER TABLE base_domains ALTER COLUMN last_seen SET DEFAULT NOW();
ALTER TABLE subdomains ALTER COLUMN first_seen SET DEFAULT NOW();
ALTER TABLE subdomains ALTER COLUMN last_seen SET DEFAULT NOW();
ALTER TABLE dns_records ALTER COLUMN last_resolved SET DEFAULT NOW();
ALTER TABLE services ALTER COLUMN first_seen SET DEFAULT NOW();
ALTER TABLE services ALTER COLUMN last_seen SET DEFAULT NOW();
ALTER TABLE scanner_ingest_failures ALTER COLUMN failed_at SET DEFAULT NOW();
ALTER TABLE grabber_ingest_failures ALTER COLUMN failed_at SET DEFAULT NOW();
ALTER TABLE schema_migrations ALTER COLUMN applied_at SET DEFAULT NOW();
