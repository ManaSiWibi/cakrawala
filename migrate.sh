#!/bin/bash
# Applies migrations/schema.sql (for a brand-new database) followed by every
# migrations/NNN_*.sql file that hasn't run yet, in filename order. Tracks
# applied migrations in a schema_migrations table so re-running is safe.
#
# Usage: ./migrate.sh

set -euo pipefail

cd "$(dirname "${BASH_SOURCE[0]}")"

if [ -f .env ]; then
    source .env
fi

if [ -z "${DATABASE_URL:-}" ]; then
    echo "Error: DATABASE_URL is not set (check .env or export it directly)."
    exit 1
fi

go run ./cmd/migrate
