// Command migrate applies migrations/schema.sql (for a brand-new database)
// followed by every migrations/NNN_*.sql file that hasn't run yet, in
// filename order. Applied migrations are tracked in a schema_migrations
// table so re-running is safe.
//
// Usage: go run ./cmd/migrate
package main

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"log/slog"
	"os"
	"path/filepath"
	"runtime"
	"sort"
	"strings"
	"time"

	"github.com/jackc/pgx/v5"
)

const migrationLockName = "github.com/cakrawala/schema-migrations"

var baselineTables = []string{
	"asns",
	"hosts",
	"base_domains",
	"subdomains",
	"dns_records",
	"services",
}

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

	// A session-level lock serializes the check/read/apply sequence across all
	// migration runners. It is released when the connection closes as well as
	// explicitly below, so an interrupted runner cannot leave a permanent lock.
	if _, err := conn.Exec(ctx,
		"SELECT pg_advisory_lock(hashtextextended($1, 0))", migrationLockName,
	); err != nil {
		return fmt.Errorf("acquire migration lock: %w", err)
	}
	defer func() {
		unlockCtx, unlockCancel := context.WithTimeout(context.Background(), 10*time.Second)
		defer unlockCancel()
		if _, unlockErr := conn.Exec(unlockCtx,
			"SELECT pg_advisory_unlock(hashtextextended($1, 0))", migrationLockName,
		); unlockErr != nil {
			slog.Warn("release migration lock failed", "error", unlockErr)
		}
	}()

	if _, err := conn.Exec(ctx, `CREATE TABLE IF NOT EXISTS schema_migrations (
		version TEXT PRIMARY KEY,
		checksum TEXT,
		applied_at TIMESTAMPTZ DEFAULT NOW()
	)`); err != nil {
		return fmt.Errorf("create schema_migrations: %w", err)
	}
	// Databases that were managed by the pre-checksum runner already have the
	// table. Keep them upgradeable; verifyApplied backfills their legacy rows
	// from the files present in this checkout before applying new migrations.
	if _, err := conn.Exec(ctx,
		"ALTER TABLE schema_migrations ADD COLUMN IF NOT EXISTS checksum TEXT",
	); err != nil {
		return fmt.Errorf("add migration checksum: %w", err)
	}

	names, err := migrationFiles(migDir)
	if err != nil {
		return err
	}
	files := make(map[string]string, len(names)+1)
	files["schema.sql"] = filepath.Join(migDir, "schema.sql")
	for _, name := range names {
		files[name] = filepath.Join(migDir, name)
	}
	checksums, err := migrationChecksums(files)
	if err != nil {
		return err
	}
	if err := verifyApplied(ctx, conn, checksums); err != nil {
		return err
	}

	if err := ensureBaseline(ctx, conn, migDir, checksums["schema.sql"]); err != nil {
		return err
	}
	for _, name := range names {
		if err := apply(ctx, conn, name, files[name]); err != nil {
			return err
		}
	}

	slog.Info("migrations complete")
	return nil
}

func migrationsDir() (string, error) {
	var starts []string
	if wd, err := os.Getwd(); err == nil {
		starts = append(starts, wd)
	}
	if executable, err := os.Executable(); err == nil {
		starts = append(starts, filepath.Dir(executable))
	}
	if _, source, _, ok := runtime.Caller(0); ok {
		starts = append(starts, filepath.Dir(source))
	}

	seen := make(map[string]struct{}, len(starts))
	for _, start := range starts {
		absStart, err := filepath.Abs(start)
		if err != nil {
			continue
		}
		if _, ok := seen[absStart]; ok {
			continue
		}
		seen[absStart] = struct{}{}
		if dir, ok := findMigrationsDir(absStart); ok {
			return dir, nil
		}
	}
	return "", fmt.Errorf("could not locate migrations directory (looked from working directory, executable, and source)")
}

func findMigrationsDir(start string) (string, bool) {
	info, err := os.Stat(start)
	if err == nil && !info.IsDir() {
		start = filepath.Dir(start)
	}
	for {
		candidate := filepath.Join(start, "migrations")
		if info, err := os.Stat(filepath.Join(candidate, "schema.sql")); err == nil && !info.IsDir() {
			return candidate, true
		}
		parent := filepath.Dir(start)
		if parent == start {
			return "", false
		}
		start = parent
	}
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

func migrationChecksums(files map[string]string) (map[string]string, error) {
	checksums := make(map[string]string, len(files))
	for name, path := range files {
		content, err := os.ReadFile(path)
		if err != nil {
			return nil, fmt.Errorf("read %s: %w", name, err)
		}
		checksums[name] = contentChecksum(content)
	}
	return checksums, nil
}

func contentChecksum(content []byte) string {
	sum := sha256.Sum256(content)
	return hex.EncodeToString(sum[:])
}

func verifyApplied(ctx context.Context, conn *pgx.Conn, checksums map[string]string) error {
	rows, err := conn.Query(ctx, "SELECT version, checksum FROM schema_migrations ORDER BY version")
	if err != nil {
		return fmt.Errorf("read applied migrations: %w", err)
	}
	type missingChecksum struct {
		version  string
		checksum string
	}
	var missing []missingChecksum
	for rows.Next() {
		var version string
		var checksum *string
		if err := rows.Scan(&version, &checksum); err != nil {
			rows.Close()
			return fmt.Errorf("read applied migration: %w", err)
		}
		expected, ok := checksums[version]
		if !ok {
			rows.Close()
			return fmt.Errorf("applied migration %q has no matching file", version)
		}
		if checksum == nil || *checksum == "" {
			missing = append(missing, missingChecksum{version: version, checksum: expected})
			continue
		}
		if *checksum != expected {
			rows.Close()
			return fmt.Errorf("migration %q checksum mismatch: database has %s, file has %s", version, *checksum, expected)
		}
	}
	if err := rows.Err(); err != nil {
		rows.Close()
		return fmt.Errorf("read applied migrations: %w", err)
	}
	rows.Close()

	for _, legacy := range missing {
		if _, err := conn.Exec(ctx,
			"UPDATE schema_migrations SET checksum = $1 WHERE version = $2 AND checksum IS NULL",
			legacy.checksum, legacy.version,
		); err != nil {
			return fmt.Errorf("record checksum for %s: %w", legacy.version, err)
		}
		slog.Info("recorded checksum for legacy migration", "migration", legacy.version)
	}
	return nil
}

func ensureBaseline(ctx context.Context, conn *pgx.Conn, migDir, checksum string) error {
	rows, err := conn.Query(ctx, `SELECT table_name
		FROM information_schema.tables
		WHERE table_schema = 'public'
		  AND table_type = 'BASE TABLE'
		  AND table_name = ANY($1)`, baselineTables)
	if err != nil {
		return fmt.Errorf("check baseline tables: %w", err)
	}
	existing := make(map[string]struct{}, len(baselineTables))
	for rows.Next() {
		var table string
		if err := rows.Scan(&table); err != nil {
			rows.Close()
			return fmt.Errorf("read baseline tables: %w", err)
		}
		existing[table] = struct{}{}
	}
	if err := rows.Err(); err != nil {
		rows.Close()
		return fmt.Errorf("read baseline tables: %w", err)
	}
	rows.Close()

	var missing []string
	for _, table := range baselineTables {
		if _, ok := existing[table]; !ok {
			missing = append(missing, table)
		}
	}
	if len(existing) != 0 && len(missing) != 0 {
		return fmt.Errorf("incomplete baseline schema: missing tables %s", strings.Join(missing, ", "))
	}

	var tracked bool
	if err := conn.QueryRow(ctx,
		"SELECT EXISTS (SELECT 1 FROM schema_migrations WHERE version = $1)", "schema.sql",
	).Scan(&tracked); err != nil {
		return fmt.Errorf("check baseline tracking: %w", err)
	}
	if len(existing) == 0 {
		if tracked {
			return fmt.Errorf("schema.sql is tracked but baseline tables are absent")
		}
		return apply(ctx, conn, "schema.sql", filepath.Join(migDir, "schema.sql"))
	}

	// An existing database may predate this runner and have no baseline row.
	// The complete table set is the only safe signal for stamping it; a partial
	// set was rejected above instead of being mistaken for a usable baseline.
	if !tracked {
		if _, err := conn.Exec(ctx, `INSERT INTO schema_migrations (version, checksum)
			VALUES ($1, $2) ON CONFLICT (version) DO NOTHING`, "schema.sql", checksum); err != nil {
			return fmt.Errorf("stamp schema.sql: %w", err)
		}
		slog.Info("existing database detected, stamped baseline schema.sql")
	} else {
		slog.Info("baseline schema.sql already applied")
	}
	return nil
}

func apply(ctx context.Context, conn *pgx.Conn, name, path string) error {
	content, err := os.ReadFile(path)
	if err != nil {
		return fmt.Errorf("read %s: %w", name, err)
	}
	checksum := contentChecksum(content)

	var appliedChecksum *string
	err = conn.QueryRow(ctx,
		"SELECT checksum FROM schema_migrations WHERE version = $1", name,
	).Scan(&appliedChecksum)
	if err == nil {
		if appliedChecksum == nil || *appliedChecksum == "" {
			return fmt.Errorf("applied migration %q has no checksum", name)
		}
		if *appliedChecksum != checksum {
			return fmt.Errorf("migration %q checksum mismatch: database has %s, file has %s", name, *appliedChecksum, checksum)
		}
		slog.Info("skip", "migration", name)
		return nil
	}
	if !errors.Is(err, pgx.ErrNoRows) {
		return fmt.Errorf("check %s: %w", name, err)
	}

	// The simple query protocol permits the multi-statement migration files.
	// Explicit BEGIN/COMMIT keeps the migration and its tracking row atomic per
	// file even if the server's implicit simple-query transaction behavior ever
	// changes.
	script := "BEGIN;\n" + string(content) + "\nINSERT INTO schema_migrations (version, checksum) VALUES (" +
		sqlStringLiteral(name) + ", " + sqlStringLiteral(checksum) + ") ON CONFLICT (version) DO NOTHING;\nCOMMIT;\n"

	slog.Info("applying", "migration", name)
	result := conn.PgConn().Exec(ctx, script)
	if _, err := result.ReadAll(); err != nil {
		_ = result.Close()
		return fmt.Errorf("apply %s: %w", name, err)
	}
	if err := result.Close(); err != nil {
		return fmt.Errorf("apply %s: %w", name, err)
	}
	return nil
}

func sqlStringLiteral(value string) string {
	return "'" + strings.ReplaceAll(value, "'", "''") + "'"
}
