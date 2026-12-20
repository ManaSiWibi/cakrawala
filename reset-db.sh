#!/bin/bash
# DEVELOPMENT ONLY: drop and recreate the database, then apply migrations.
# Usage: ./reset-db.sh
# The script intentionally never prints DATABASE_URL or its credentials.

set -Eeuo pipefail

if [[ ${ENVIRONMENT:-development} != development && ${ENVIRONMENT:-development} != dev ]]; then
    echo "Refusing to reset a non-development environment (set ENVIRONMENT=development explicitly)." >&2
    exit 1
fi

if [[ -f .env ]]; then
    set -a
    # shellcheck disable=SC1091
    source .env
    set +a
fi

DATABASE_URL="${DATABASE_URL:-postgres://postgres@localhost:5432/scanbase}"

# Parse the database URL with PostgreSQL's own client. Avoid printing the URL;
# psql receives it only as an argument. The SQL identifier is validated and
# quoted below rather than interpolating arbitrary user input.
DB_NAME="$(psql "$DATABASE_URL" -AtX -c 'SELECT current_database();' 2>/dev/null)" || {
    echo "Error: cannot connect to PostgreSQL using DATABASE_URL." >&2
    exit 1
}
if [[ ! $DB_NAME =~ ^[a-zA-Z_][a-zA-Z0-9_$-]*$ ]]; then
    echo "Error: database name is not a safe SQL identifier." >&2
    exit 1
fi

# Use the same server/credentials while connecting to the maintenance database.
# psql's --dbname URI replacement is avoided; this keeps URL parsing in libpq.
MAINTENANCE_URL="$(DATABASE_URL="$DATABASE_URL" DB_NAME="$DB_NAME" python3 - <<'PY'
import os
from urllib.parse import urlsplit, urlunsplit
u = urlsplit(os.environ["DATABASE_URL"])
print(urlunsplit((u.scheme, u.netloc, "/postgres", u.query, u.fragment)))
PY
)" || {
    echo "Error: could not prepare maintenance connection." >&2
    exit 1
}

printf 'This will DROP and RECREATE the development database %q. Continue? (yes/no): ' "$DB_NAME"
read -r confirm
if [[ $confirm != yes ]]; then
    echo "Aborted."
    exit 1
fi

# Never mask failures: a failed DROP/CREATE/migration must stop the reset.
psql "$MAINTENANCE_URL" -v ON_ERROR_STOP=1 -X -c "DROP DATABASE IF EXISTS \"$DB_NAME\";"
psql "$MAINTENANCE_URL" -v ON_ERROR_STOP=1 -X -c "CREATE DATABASE \"$DB_NAME\";"
./migrate.sh

echo "Development database reset complete."
