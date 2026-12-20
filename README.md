# Cakrawala - Shodan-like Service

A small-scale Shodan-like service built with Go and PostgreSQL that scans, enriches, and indexes internet services.

## Prerequisites

1. **Go 1.25+** - Install from [golang.org](https://golang.org/dl/)
2. **PostgreSQL 15+** - Install and start PostgreSQL server
3. **External Tools:**
   - **Naabu:** `go install -v github.com/projectdiscovery/naabu/v2/cmd/naabu@latest`
   - **ZGrab2:** Download from [zmap/zgrab2 releases](https://github.com/zmap/zgrab2/releases)
4. **GeoIP Databases (choose one):**
   - **MaxMind GeoLite2 (Free):**
     - Download [GeoLite2-City.mmdb](https://dev.maxmind.com/geoip/geolite2-free-geolocation-data)
     - Download [GeoLite2-ASN.mmdb](https://dev.maxmind.com/geoip/geolite2-free-geolocation-data)
   - **IPInfo Databases (Commercial/Free tier available):**
     - Download from [IPInfo Data Downloads](https://ipinfo.io/data-downloads)
     - IPInfo databases use MaxMind format and are compatible
     - **[IPinfo Lite](https://ipinfo.io/developers/ipinfo-lite-database) is country-level only** — it carries
       `network`, `country`, `country_code`, `continent`, `continent_code`, `asn`, `as_name`, `as_domain`
       and **no city or region data**. Use a MaxMind City database (or a fuller IPinfo location bundle)
       if you need `hosts.city` populated.
     - IPinfo Lite is licensed **CC BY-SA 4.0 and requires attribution** — see [Attribution](#attribution)

## Setup

### 1. Database Setup

Create a PostgreSQL database:

```bash
createdb scanbase
# or
psql -c "CREATE DATABASE scanbase;"
```

Apply the baseline schema and all ordered migrations:

```bash
export DATABASE_URL="postgres://user:password@localhost:5432/scanbase"
./migrate.sh
```

### 2. Install Dependencies

```bash
go mod download
```

### 3. Environment Variables

**Quick Setup (if GeoIP databases are in project root):**
```bash
source setup-env.sh
```

**Manual Setup:**
Set the following environment variables:

**Option 1: Using MaxMind GeoLite2 (Free):**
```bash
export DATABASE_URL="postgres://user:password@localhost:5432/scanbase"
export GEOIP_CITY_DB="./GeoLite2-City.mmdb"  # Or absolute path
export GEOIP_ASN_DB="./GeoLite2-ASN.mmdb"    # Or absolute path
export NAABU_PATH="naabu"  # Default: assumes naabu is in PATH
export ZGRAB2_PATH="zgrab2"  # Default: assumes zgrab2 is in PATH
```

**Option 2: Using IPInfo Database (Priority over MaxMind if both are set):**

> ⚠️ `IPINFO_DB` **wins over `GEOIP_CITY_DB`/`GEOIP_ASN_DB` when both are configured.** If the IPinfo file
> is the Lite bundle, that silently drops city enrichment, because Lite has no city field — newly enriched
> hosts get `country_code`, `continent_code`, `asn`, `organization` and `as_domain`, but `city` stays NULL.
> Unset `IPINFO_DB` to fall back to MaxMind if city data matters more than IPinfo's ASN coverage.

```bash
export DATABASE_URL="postgres://user:password@localhost:5432/scanbase"
export IPINFO_DB="./ipinfo_lite.mmdb"  # Single combined database file (recommended)
export NAABU_PATH="naabu"
export ZGRAB2_PATH="zgrab2"
```

**Option 2b: Using Separate IPInfo Databases (if available):**
```bash
export DATABASE_URL="postgres://user:password@localhost:5432/scanbase"
export IPINFO_CITY_DB="./ipinfo-city.mmdb"  # Or absolute path
export IPINFO_ASN_DB="./ipinfo-asn.mmdb"    # Or absolute path
export NAABU_PATH="naabu"
export ZGRAB2_PATH="zgrab2"
```

**Note:** 
- IPInfo typically provides a single combined database file (`ipinfo_lite.mmdb`) - use `IPINFO_DB` for this
- If both IPInfo and MaxMind databases are set, IPInfo databases take priority
- If your databases are in the project root, you can use relative paths like `./GeoLite2-City.mmdb` or `./ipinfo_lite.mmdb`
- IPInfo databases use MaxMind format and are fully compatible
- When using a single IPInfo database file, it will be used for both city and ASN lookups

## Usage

### 1. Resolver - DNS Resolution & Enrichment

Resolves domains to IPs and enriches them with GeoIP data:

```bash
# Create domains.txt with one domain per line
echo "example.com" > domains.txt
echo "google.com" >> domains.txt

# Run resolver (processes all domains)
go run cmd/resolver/main.go -domains domains.txt -workers 50

# Run resolver (skip domains processed in last 7 days - much faster!)
go run cmd/resolver/main.go -domains domains.txt -workers 50 -skip-recent-days 7

# Run resolver (only process domains not in database - fastest!)
go run cmd/resolver/main.go -domains domains.txt -workers 50 -only-new

# Combine flags: skip recent + only new (processes only new domains)
go run cmd/resolver/main.go -domains domains.txt -workers 50 -only-new -skip-recent-days 7
```

### 2. Scanner - Port Scanning

Scans discovered hosts for open ports:

```bash
go run cmd/scanner/main.go -workers 100 -days 3
```

### 3. Grabber - Banner Grabbing

Grabs banners and extracts software information:

```bash
# HTTP services
go run cmd/grabber/main.go -protocol http -workers 50

# SSH services
go run cmd/grabber/main.go -protocol ssh -workers 50

# TLS services
go run cmd/grabber/main.go -protocol tls -workers 50
```

### 4. API Server

Start the web API server:

```bash
go run cmd/api/main.go -port 8080
```

#### API Endpoints

- `GET /search?q=software:Apache` - Search services
- `GET /search?q=software:Apache port:80 country:US` - Advanced search
- `GET /host/:ip` - Get host details with all services
- `GET /domains` - List base domains (with pagination: `?limit=100&offset=0&tld=com`)
- `GET /domains/:domain` - Get base domain details with all subdomains
- `GET /domains/:domain/subdomains` - Get only subdomains for a base domain
- `GET /health` - Health check

#### Query Syntax

The advanced query parser supports:

- `software:Apache` - Search by software name (case-insensitive)
- `port:80` - Search by port number
- `country:US` - Search by country code (2-letter)
- `asn:12345` - Search by ASN number
- `city:"New York"` - Search by a multi-word city name
- `cidr:203.0.113.0/24` - Search within an IPv4 or IPv6 network
- `cctld:id` - Search services linked to domains with the Indonesian ccTLD; multi-label suffixes such as `co.id` also match
- Multiple conditions: `software:Apache port:80 country:US cctld:id`

### Admin dashboard

The dashboard includes an operator panel for recent ingestion activity and allowlisted resolver, scanner, and grabber jobs. The admin API is **disabled unless `ADMIN_TOKEN` is configured**; it uses a separate bearer token from `API_AUTH_TOKEN`.

Set a strong secret in `.env` before starting the Compose deployment:

```bash
ADMIN_TOKEN=<strong-random-secret>
docker compose -p cakrawala-app -f compose.yaml up -d --build
```

Open `http://127.0.0.1:8080` locally or `http://100.112.31.127:8080` over Tailscale, then enter the admin token. Admin job history contains parameters and status only; process output is not retained. Only one job runs at a time. Scanner jobs require explicit ports (full-port scans are not available through the dashboard); resolver and grabber jobs use the domain list and IPInfo database mounted into the API container.

## Project Structure

```
cakrawala/
├── cmd/
│   ├── resolver/     # DNS resolution & enrichment
│   ├── scanner/      # Port scanning with Naabu
│   ├── grabber/      # Banner grabbing with ZGrab2
│   └── api/          # Web API server
├── internal/
│   ├── db/           # Database connection & helpers
│   ├── geoip/        # GeoIP enrichment logic
│   └── models/       # Data models
├── migrations/
│   ├── schema.sql    # Baseline database schema
│   └── NNN_*.sql     # Required ordered migrations (run via migrate.sh)
└── go.mod
```

## Development

### Running Tests

```bash
go test ./...
```

### Building Binaries

```bash
# Build all
go build ./cmd/resolver
go build ./cmd/scanner
go build ./cmd/grabber
go build ./cmd/api

# Or build all at once
for dir in cmd/*/; do go build "./$dir"; done
```

## Attribution

Cakrawala's own code is MIT (below), but the GeoIP databases it reads carry their own terms, and those
terms follow the data — including data this project re-exposes through the search API.

- **[IPinfo Lite](https://ipinfo.io/developers/ipinfo-lite-database)** (`IPINFO_DB`) is published under
  [CC BY-SA 4.0](https://creativecommons.org/licenses/by-sa/4.0/) and **requires attribution**. If you
  deploy Cakrawala with this database, credit IPinfo — e.g. "IP address data powered by
  [IPinfo](https://ipinfo.io)". Note that ShareAlike also constrains how derived data may be redistributed.
- **MaxMind GeoLite2** (`GEOIP_CITY_DB` / `GEOIP_ASN_DB`) has its own
  [end-user license](https://www.maxmind.com/en/geolite2/eula) and attribution requirement.

Neither obligation is satisfied automatically — a deployment that serves this data publicly needs the
notice on the deploying side.

## License

MIT
