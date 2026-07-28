// Command migrate applies migrations/schema.sql (for a brand-new database)
// followed by every migrations/NNN_*.sql file that hasn't run yet, in
// filename order. Applied migrations are tracked in a schema_migrations
// table so re-running is safe.
//
// Usage: go run ./cmd/migrate
package main

import (
	"context"
	"fmt"
	"log/slog"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"time"

	"github.com/jackc/pgx/v5"
)

func main() {
	if err := run(); err != nil {
		slog.Error("migration failed", "error", err)
		os.Exit(1)
	}
}

func run() error {
	dbURL := os.Getenv("DATABASE_URL")
	if dbURL == "" {
		return fmt.Errorf("DATABASE_URL is not set")
	}

	migDir, err := migrationsDir()
	if err != nil {
		return err
	}

	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Minute)
	defer cancel()

	conn, err := pgx.Connect(ctx, dbURL)
	if err != nil {
		return fmt.Errorf("connect: %w", err)
	}
	defer conn.Close(ctx)

	if _, err := conn.Exec(ctx, `CREATE TABLE IF NOT EXISTS schema_migrations (
		version TEXT PRIMARY KEY,
		applied_at TIMESTAMPTZ DEFAULT (NOW() AT TIME ZONE 'UTC')
	)`); err != nil {
		return fmt.Errorf("create schema_migrations: %w", err)
	}

	var hostsExists bool
	if err := conn.QueryRow(ctx,
		"SELECT EXISTS (SELECT 1 FROM information_schema.tables WHERE table_name = 'hosts')",
	).Scan(&hostsExists); err != nil {
		return fmt.Errorf("check hosts table: %w", err)
	}

	if hostsExists {
		// Database predates this tool (e.g. production) - tables already exist,
		// so schema.sql's raw CREATE TABLE statements would fail. Stamp it as
		// applied and let the incremental migrations below (all idempotent)
		// bring the schema up to date.
		slog.Info("existing database detected, skipping baseline schema.sql")
		if _, err := conn.Exec(ctx,
			"INSERT INTO schema_migrations (version) VALUES ('schema.sql') ON CONFLICT DO NOTHING",
		); err != nil {
			return fmt.Errorf("stamp schema.sql: %w", err)
		}
	} else {
		if err := apply(ctx, conn, "schema.sql", filepath.Join(migDir, "schema.sql")); err != nil {
			return err
		}
	}

	names, err := migrationFiles(migDir)
	if err != nil {
		return err
	}
	for _, name := range names {
		if err := apply(ctx, conn, name, filepath.Join(migDir, name)); err != nil {
			return err
		}
	}

	slog.Info("migrations complete")
	return nil
}

func migrationsDir() (string, error) {
	wd, err := os.Getwd()
	if err != nil {
		return "", err
	}
	return filepath.Join(wd, "migrations"), nil
}

func migrationFiles(migDir string) ([]string, error) {
	entries, err := os.ReadDir(migDir)
	if err != nil {
		return nil, fmt.Errorf("read migrations dir: %w", err)
	}
	var names []string
	for _, e := range entries {
		if e.IsDir() || e.Name() == "schema.sql" || !strings.HasSuffix(e.Name(), ".sql") {
			continue
		}
		names = append(names, e.Name())
	}
	sort.Strings(names)
	return names, nil
}

func apply(ctx context.Context, conn *pgx.Conn, name, path string) error {
	var already bool
	if err := conn.QueryRow(ctx,
		"SELECT EXISTS (SELECT 1 FROM schema_migrations WHERE version = $1)", name,
	).Scan(&already); err != nil {
		return fmt.Errorf("check %s: %w", name, err)
	}
	if already {
		slog.Info("skip", "migration", name)
		return nil
	}

	content, err := os.ReadFile(path)
	if err != nil {
		return fmt.Errorf("read %s: %w", name, err)
	}

	// The tracking INSERT is appended to the same script so it commits
	// atomically with the migration itself (see protocol note below).
	script := string(content) + fmt.Sprintf("\nINSERT INTO schema_migrations (version) VALUES ('%s');\n", name)

	slog.Info("applying", "migration", name)
	// Uses the simple query protocol (via pgconn directly) since migration
	// files contain multiple semicolon-separated statements, which pgx's
	// default extended-protocol Exec does not support. Postgres runs an
	// entire simple-query message as one implicit transaction, so this
	// stays atomic per file - matching psql -1 semantics.
	result := conn.PgConn().Exec(ctx, script)
	if _, err := result.ReadAll(); err != nil {
		return fmt.Errorf("apply %s: %w", name, err)
	}
	if err := result.Close(); err != nil {
		return fmt.Errorf("apply %s: %w", name, err)
	}
	return nil
}
