#!/bin/bash
# Quick setup script for environment variables
# Usage: source setup-env.sh

# Load .env file if it exists
if [ -f .env ]; then
    echo "Loading environment variables from .env file..."
    # Export variables from .env file, ignoring comments and empty lines
    # This handles values with spaces and special characters better
    set -a
    source .env
    set +a
fi

# Set default values if not already set
export DATABASE_URL="${DATABASE_URL:-postgres://postgres@localhost:5432/scanbase}"

# IPInfo databases take priority over MaxMind if both are set
# IPInfo typically provides a single combined database file (ipinfo_lite.mmdb)
if [ -z "$IPINFO_DB" ] && [ -z "$IPINFO_CITY_DB" ] && [ -z "$GEOIP_CITY_DB" ]; then
    # Set MaxMind defaults only if no IPInfo or MaxMind databases are configured
    export GEOIP_CITY_DB="${GEOIP_CITY_DB:-$(pwd)/GeoLite2-City.mmdb}"
    export GEOIP_ASN_DB="${GEOIP_ASN_DB:-$(pwd)/GeoLite2-ASN.mmdb}"
fi

echo "Environment variables set:"
echo "  DATABASE_URL=$DATABASE_URL"
if [ -n "$IPINFO_DB" ]; then
    echo "  IPINFO_DB=$IPINFO_DB (using IPInfo combined database)"
elif [ -n "$IPINFO_CITY_DB" ] || [ -n "$IPINFO_ASN_DB" ]; then
    echo "  IPINFO_CITY_DB=${IPINFO_CITY_DB:-not set} (using IPInfo databases)"
    echo "  IPINFO_ASN_DB=${IPINFO_ASN_DB:-not set} (using IPInfo databases)"
elif [ -n "$GEOIP_CITY_DB" ]; then
    echo "  GEOIP_CITY_DB=$GEOIP_CITY_DB (using MaxMind database)"
    echo "  GEOIP_ASN_DB=$GEOIP_ASN_DB (using MaxMind database)"
fi

