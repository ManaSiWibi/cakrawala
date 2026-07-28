#!/bin/bash
# Script to drop and recreate the database with clean schema
# Usage: ./reset-db.sh

set -e

# Load environment variables
if [ -f .env ]; then
    source .env
fi

DATABASE_URL="${DATABASE_URL:-postgres://postgres@localhost:5432/scanbase}"

# Extract database name from DATABASE_URL
DB_NAME=$(echo "$DATABASE_URL" | sed -n 's/.*\/\([^?]*\).*/\1/p')
if [ -z "$DB_NAME" ]; then
    echo "Error: Could not extract database name from DATABASE_URL: $DATABASE_URL"
    exit 1
fi

# Extract connection string without database name
DB_CONN_STR=$(echo "$DATABASE_URL" | sed 's|/[^/]*$||')

echo "Testing database connection..."
if ! psql "$DB_CONN_STR/postgres" -c "SELECT 1;" > /dev/null 2>&1; then
    echo "Error: Cannot connect to PostgreSQL server at $DB_CONN_STR"
    echo "Please check your DATABASE_URL and ensure PostgreSQL is running."
    exit 1
fi

echo "✓ Database connection successful"
echo ""
echo "This will DROP and RECREATE the database: $DB_NAME"
echo "Connection: $DB_CONN_STR"
read -p "Are you sure? (yes/no): " confirm

if [ "$confirm" != "yes" ]; then
    echo "Aborted."
    exit 1
fi

echo "Dropping database..."
psql "$DB_CONN_STR/postgres" -c "DROP DATABASE IF EXISTS $DB_NAME;" || true

echo "Creating database..."
psql "$DB_CONN_STR/postgres" -c "CREATE DATABASE $DB_NAME;"

echo "Applying schema and migrations..."
./migrate.sh

echo "Database reset complete!"
echo "You can now run the resolver, scanner, and grabber."

