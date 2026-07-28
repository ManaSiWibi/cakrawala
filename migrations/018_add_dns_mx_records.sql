-- Migration: Add MX records table
-- Stores MX exchanges for subdomains resolved by the resolver

CREATE TABLE IF NOT EXISTS dns_mx_records (
    mx_id BIGSERIAL PRIMARY KEY,
    subdomain_id BIGINT NOT NULL REFERENCES subdomains(subdomain_id) ON DELETE CASCADE,
    preference INTEGER NOT NULL,
    exchange TEXT NOT NULL,
    last_resolved TIMESTAMP WITH TIME ZONE DEFAULT NOW(),
    created_at TIMESTAMP WITH TIME ZONE DEFAULT NOW()
);

CREATE UNIQUE INDEX IF NOT EXISTS idx_dns_mx_unique ON dns_mx_records(subdomain_id, exchange);

CREATE INDEX IF NOT EXISTS idx_dns_mx_exchange ON dns_mx_records(exchange);
