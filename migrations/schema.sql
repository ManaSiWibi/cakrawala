-- Set timezone to UTC for consistency
SET timezone = 'UTC';

-- Trigram support for ILIKE '%value%' search (software/version/city) - a
-- leading wildcard can never use a plain btree index.
CREATE EXTENSION IF NOT EXISTS pg_trgm;

-- Create the 'asns' table
-- organization is an ASN-level attribute, not a per-host one; centralizing it
-- here means a GeoIP re-enrichment updates one row instead of every host
-- under that ASN. country_code/continent_code stay on hosts since they're
-- per-IP geolocation and can differ within one ASN (e.g. multi-region cloud).
CREATE TABLE asns (
    asn BIGINT PRIMARY KEY,
    organization VARCHAR(255),
    as_domain VARCHAR(255),
    first_seen TIMESTAMP WITH TIME ZONE DEFAULT (NOW() AT TIME ZONE 'UTC'),
    last_seen TIMESTAMP WITH TIME ZONE DEFAULT (NOW() AT TIME ZONE 'UTC')
);

-- Create the 'hosts' table
-- This table stores unique IP addresses and their enrichment data.
CREATE TABLE hosts (
    host_id BIGSERIAL PRIMARY KEY,
    ip_address INET NOT NULL,
    country_code CHAR(2),
    city VARCHAR(255),
    asn BIGINT CONSTRAINT fk_hosts_asn REFERENCES asns(asn),
    continent_code CHAR(2),
    first_seen TIMESTAMP WITH TIME ZONE DEFAULT (NOW() AT TIME ZONE 'UTC'),
    last_seen TIMESTAMP WITH TIME ZONE DEFAULT (NOW() AT TIME ZONE 'UTC'),

    -- An IP address must be unique
    CONSTRAINT uq_ip_address UNIQUE(ip_address)
);

-- Create indexes for fast lookups on hosts
CREATE INDEX idx_hosts_ip_address ON hosts(ip_address);
CREATE INDEX idx_hosts_asn ON hosts(asn);
CREATE INDEX idx_hosts_country_code ON hosts(country_code);
CREATE INDEX idx_hosts_continent_code ON hosts(continent_code);
CREATE INDEX idx_hosts_country_asn ON hosts(country_code, asn);
CREATE INDEX idx_hosts_city_trgm ON hosts USING GIN (city gin_trgm_ops);

-- Create the 'base_domains' table
-- This stores base domains (e.g., "echo.or.id", "example.com")
CREATE TABLE base_domains (
    base_domain_id BIGSERIAL PRIMARY KEY,
    domain_name VARCHAR(255) NOT NULL,
    tld VARCHAR(50),  -- Top-level domain (e.g., "or.id", "co.uk", "com")
    first_seen TIMESTAMP WITH TIME ZONE DEFAULT (NOW() AT TIME ZONE 'UTC'),
    last_seen TIMESTAMP WITH TIME ZONE DEFAULT (NOW() AT TIME ZONE 'UTC'),
    
    -- A domain name must be unique
    CONSTRAINT uq_base_domain_name UNIQUE(domain_name)
);

-- Create indexes for base_domains
CREATE INDEX idx_base_domains_domain_name ON base_domains(domain_name);
CREATE INDEX idx_base_domains_tld ON base_domains(tld);

-- Create the 'subdomains' table
-- This stores subdomains linked to base domains (e.g., "1dekade.echo.or.id")
CREATE TABLE subdomains (
    subdomain_id BIGSERIAL PRIMARY KEY,
    base_domain_id BIGINT NOT NULL REFERENCES base_domains(base_domain_id) ON DELETE CASCADE,
    subdomain_name VARCHAR(255) NOT NULL,  -- Just the subdomain part (e.g., "1dekade")
    full_domain_name VARCHAR(255) NOT NULL,  -- Full domain (e.g., "1dekade.echo.or.id")
    resolved BOOLEAN DEFAULT TRUE,  -- TRUE if the subdomain has DNS records, FALSE otherwise
    first_seen TIMESTAMP WITH TIME ZONE DEFAULT (NOW() AT TIME ZONE 'UTC'),
    last_seen TIMESTAMP WITH TIME ZONE DEFAULT (NOW() AT TIME ZONE 'UTC'),

    -- Full domain name must be unique
    CONSTRAINT uq_full_domain_name UNIQUE(full_domain_name)
);

-- Create indexes for subdomains
CREATE INDEX idx_subdomains_base_domain_id ON subdomains(base_domain_id);
CREATE INDEX idx_subdomains_full_domain_name ON subdomains(full_domain_name);
CREATE INDEX idx_subdomains_subdomain_name ON subdomains(subdomain_name);
CREATE INDEX idx_subdomains_last_seen ON subdomains(last_seen);  -- For skip-recent-days optimization
CREATE INDEX idx_subdomains_resolved ON subdomains(resolved);

COMMENT ON COLUMN subdomains.resolved IS 'TRUE if the subdomain has DNS records (has resolved to IP addresses), FALSE otherwise. This flag should always match the existence of DNS records.';

-- Create the 'dns_records' table
-- This table links subdomains (many) to hosts (many).
CREATE TABLE dns_records (
    record_id BIGSERIAL PRIMARY KEY,
    subdomain_id BIGINT NOT NULL REFERENCES subdomains(subdomain_id) ON DELETE CASCADE,
    host_id BIGINT REFERENCES hosts(host_id) ON DELETE CASCADE,
    record_type VARCHAR(10),
    record_target TEXT,
    record_priority INT,
    txt_value TEXT,
    last_resolved TIMESTAMP WITH TIME ZONE DEFAULT (NOW() AT TIME ZONE 'UTC')
);

-- Unique combination of domain, record type, target, host, priority, and value.
-- Uses COALESCE so NULL host_id/record_priority/txt_value (TXT records, NS/MX records
-- without a resolved IP) still dedupe correctly - a plain UNIQUE constraint would treat
-- every NULL as distinct and let ON CONFLICT insert duplicate rows on each re-resolution.
CREATE UNIQUE INDEX uq_dns_records_unique ON dns_records (
    subdomain_id,
    record_type,
    COALESCE(record_target, ''),
    COALESCE(host_id, -1),
    COALESCE(record_priority, -1),
    COALESCE(txt_value, '')
);

-- Create indexes for fast joins
CREATE INDEX idx_dns_records_subdomain_id ON dns_records(subdomain_id);
CREATE INDEX idx_dns_records_host_id ON dns_records(host_id);

-- Create the 'services' table
-- This is the core data: what ports/software are on what host.
CREATE TABLE services (
    service_id BIGSERIAL PRIMARY KEY,
    host_id BIGINT NOT NULL REFERENCES hosts(host_id) ON DELETE CASCADE,
    port INT NOT NULL,
    protocol VARCHAR(10) NOT NULL DEFAULT 'tcp',
    
    -- Banner grabbing results
    banner_raw TEXT,
    software VARCHAR(255),
    version VARCHAR(100),
    http_status_code INT,
    metadata JSONB,
    http_body_raw TEXT,
    certificate TEXT,

    -- Timestamps
    first_seen TIMESTAMP WITH TIME ZONE DEFAULT (NOW() AT TIME ZONE 'UTC'),
    last_seen TIMESTAMP WITH TIME ZONE DEFAULT (NOW() AT TIME ZONE 'UTC'),

    -- A host can only have one service per port/protocol
    CONSTRAINT uq_host_port_protocol UNIQUE(host_id, port, protocol)
);

-- Create indexes for fast lookups on services (the "Shodan" part)
CREATE INDEX idx_services_host_id ON services(host_id);
CREATE INDEX idx_services_port ON services(port);
CREATE INDEX idx_services_software ON services(software);
CREATE INDEX idx_services_software_version ON services(software, version);
CREATE INDEX idx_services_http_status ON services(http_status_code);
CREATE INDEX idx_services_software_trgm ON services USING GIN (software gin_trgm_ops);
CREATE INDEX idx_services_version_trgm ON services USING GIN (version gin_trgm_ops);
-- Note: no index on metadata - nothing queries it (see migration 025); it's
-- write-only storage for grabber-side data (e.g. security.txt hashes).

