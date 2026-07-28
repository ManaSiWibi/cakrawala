# CLAUDE.md

This file provides guidance to Claude Code (claude.ai/code) when working with code in this repository.

## Project Overview

Cakrawala is a Shodan-like internet scanning service. It resolves domains, scans for open ports, grabs banners, and provides a query API. Go 1.24+ with PostgreSQL.

## Common Commands

```bash
# Setup
go mod download
psql $DATABASE_URL < migrations/schema.sql

# Build all binaries
go build ./cmd/resolver && go build ./cmd/scanner && go build ./cmd/grabber && go build ./cmd/api

# Run components
go run cmd/resolver/main.go -domains domains.txt -workers 50
go run cmd/scanner/main.go -workers 100 -days 3
go run cmd/grabber/main.go -protocol http -workers 200
go run cmd/api/main.go -port 8080

# Tests
go test ./...

# Environment (GeoIP databases in project root)
source setup-env.sh
```

## Architecture

### Pipeline: Resolver → Scanner → Grabber → API

```
domains.txt → resolver → hosts + dns_records
                              ↓
                         scanner (naabu) → services (ports)
                                        ↓
                                  grabber (zgrab2) → banners + certificates
                                                      ↓
                                                    api → search
```

### Components (line counts)

| Component | LOC | Purpose | Hot Paths |
|-----------|-----|---------|-----------|
| resolver | ~1180 | DNS resolution (A/MX/NS/TXT/CNAME), GeoIP enrichment, DB upsert | `processDomain`, `processDomainWithRetry` |
| scanner | ~1103 | Port scanning via Naabu library, batch DB writes | `Naabu RunEnumeration`, callbacks, `ingestWorker` |
| grabber | ~2348 | Multi-protocol banner grabbing via ZGrab2, security.txt checks | `processProtocol`, `runZGrab2Batch`, `updateWorker` |
| api | ~508 | HTTP search API over services | `BuildSQL`, JSON marshaling |
| geoip | ~222 | MMDB lookups (MaxMind/IPInfo) | `Enrich` per-IP lookup |

**Grabber** is the largest component — handles HTTP, TLS, SSH, SMTP, FTP, MySQL, PostgreSQL, MongoDB, Redis, NTP, SMB, and others.

### External Dependencies

- **Naabu** — Go library for port scanning (`github.com/projectdiscovery/naabu/v2`)
- **ZGrab2** — Banner grabbing tool, called as subprocess or via library mode (`github.com/zmap/zgrab2`)
- **pgx/v5** — PostgreSQL driver
- **geoip2-golang** — MaxMind GeoIP2 lookups

Set paths via `NAABU_PATH` and `ZGRAB2_PATH` env vars if not in PATH.

### Database Schema

```
hosts → subdomains → dns_records
    ↓
services (port, banner, software, version, certificate, metadata)
```

Key indexes: `hosts(ip_address)`, `hosts(asn)`, `services(software, port)`, `subdomains(full_domain_name)`, `dns_records(host_id)`.

## Internal Packages

| Package | Purpose |
|---------|---------|
| `internal/db` | Thin pgxpool wrapper; `DATABASE_URL` from env; pool sized via `DB_MAX_CONNS`/`DB_MIN_CONNS` (default 50/2) |
| `internal/domain` | Domain parser (302 LOC); second-level TLD support for 10+ country zones |
| `internal/geoip` | MMDB enricher; MaxMind GeoIP2 + IPInfo format support |
| `internal/models` | Plain DTO structs: `host`, `domain`, `service` |
| `internal/query` | Search parser; builds ILIKE/SQL from `software:nginx port:443 country:US` |

## Key Implementation Details

### Domain Parsing (`internal/domain/parser.go`)
Handles complex TLDs: `.or.id`, `.co.id`, `.co.uk`, `.com.au`, `.go.id`, etc. Parses into `base_domain`, `subdomain`, `TLD`, `full_domain_name`.

### Query Parser (`internal/query/parser.go`)
Parses search syntax: `software:nginx port:443 country:US asn:15169 city:"New York"`. Builds SQL with ILIKE for text, exact match for numerics.

### Resolver Optimizations
- DNS resolution **outside** DB transaction (reduces lock time)
- `skip-recent-days` / `only-new` flags avoid re-processing domains
- Advisory locks (`pg_advisory_xact_lock`) sorted by IP hash to prevent deadlocks
- Batch DNS record inserts via single INSERT with VALUES (deduped)

### Scanner Notes
- Naabu `RunEnumeration` with callbacks; per-port `time.After(100ms)` allocation
- 100 ingestion workers with batch-size-100 DB flushes
- Full-port scans are expensive; sequential protocol processing

### Grabber Batch Processing
- Batches of 100 targets; ZGrab2 library mode (subprocess for postgres)
- DB writes via `pgx.Batch` with 5-item flush threshold across 200 workers
- `security.txt` fetch adds 1-2 extra HTTP requests per target (with refetch)
- HTTP body capped at 128KB; stored in `http_body_raw`
- TLS cert stored in `certificate` column; SHA256 hash computed for security.txt

### GeoIP Enrichment
- MMDB mmap lookups; IPInfo records decode into a typed struct (`ipinfoRecord`), ~2.5x faster and 3.75x fewer allocations than the previous `map[string]interface{}`
- Cached per transaction (`geoCache`), so an IP appearing as both an A and an MX/NS target is looked up once
- Returns country, continent, ASN, organization, AS domain. **The IPinfo Lite bundle has no city field**, so `hosts.city` stays NULL for IPInfo-enriched rows; existing city values are legacy MaxMind data
- `ipinfo/go` is an API client (network call per lookup, needs a token) — not usable for local MMDB files; `maxminddb-golang` is correct here
- IPinfo Lite ships exactly 8 fields (`network`, `country`, `country_code`, `continent`, `continent_code`, `asn`, `as_name`, `as_domain`); `asn` is text (`"AS15169"`), not numeric
- **`IPINFO_DB` overrides `GEOIP_CITY_DB`** — configuring both silently drops city enrichment
- IPinfo Lite is CC BY-SA 4.0 and requires attribution; see README "Attribution"

### API Notes
- Routes: `/search`, `/host/:ip`, `/domains`, `/domains/:domain`, `/domains/:domain/subdomains`, `/health`
- Separate `COUNT(*)` query for pagination; OFFSET-based pagination
- `http.Server` has read/write/idle timeouts; each request gets a 10s-bounded context derived from `r.Context()`
- Detail endpoints are bounded: `/host/:ip` caps services at 2000; `/domains/:domain(/subdomains)` accept `limit`/`offset` (default 1000, max 5000)

## Environment Variables

```bash
DATABASE_URL=postgres://...@localhost:5432/scanbase
GEOIP_CITY_DB=./GeoLite2-City.mmdb
GEOIP_ASN_DB=./GeoLite2-ASN.mmdb
IPINFO_DB=./ipinfo_lite.mmdb  # Overrides above if set
NAABU_PATH=naabu
ZGRAB2_PATH=zgrab2
```
