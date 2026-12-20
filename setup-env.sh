#!/bin/bash
# Load local development environment variables without printing secrets.
# Usage: source setup-env.sh

if [ -f .env ]; then
    echo "Loading environment variables from .env file..."
    set -a
    # shellcheck disable=SC1091
    source .env
    set +a
fi

# Development default only. Never echo DATABASE_URL: it may contain credentials.
export DATABASE_URL="${DATABASE_URL:-postgres://postgres@localhost:5432/scanbase}"

# IPInfo databases take priority over MaxMind if both are set.
if [ -z "${IPINFO_DB:-}" ] && [ -z "${IPINFO_CITY_DB:-}" ] && [ -z "${GEOIP_CITY_DB:-}" ]; then
    export GEOIP_CITY_DB="${GEOIP_CITY_DB:-$(pwd)/GeoLite2-City.mmdb}"
    export GEOIP_ASN_DB="${GEOIP_ASN_DB:-$(pwd)/GeoLite2-ASN.mmdb}"
fi

echo "Environment variables loaded (credentials omitted)."
if [ -n "${IPINFO_DB:-}" ]; then
    echo "  IPInfo database configured"
elif [ -n "${IPINFO_CITY_DB:-}" ] || [ -n "${IPINFO_ASN_DB:-}" ]; then
    echo "  IPInfo databases configured"
elif [ -n "${GEOIP_CITY_DB:-}" ]; then
    echo "  MaxMind databases configured"
else
    echo "  No GeoIP database configured"
fi
