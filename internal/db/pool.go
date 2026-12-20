package db

import (
	"context"
	"fmt"
	"os"
	"strconv"
	"strings"
	"time"

	"log/slog"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"
)

const (
	defaultApplicationName      = "cakrawala"
	defaultMaxConns             = 50
	defaultMinConns             = 2
	defaultStatementTimeout     = 30 * time.Second
	defaultLockTimeout          = 5 * time.Second
	defaultMaxConnLifetime      = 30 * time.Minute
	defaultMaxConnIdleTime      = 5 * time.Minute
	defaultHealthCheckPeriod    = time.Minute
	maxSupportedPoolConnections = int64(1<<31 - 1)
)

// Pool wraps pgxpool.Pool for easier usage
type Pool struct {
	pool *pgxpool.Pool
}

// Pool returns the underlying pgxpool.Pool
func (p *Pool) Pool() *pgxpool.Pool {
	return p.pool
}

// NewPool creates a new database connection pool
func NewPool(ctx context.Context) (*Pool, error) {
	databaseURL := os.Getenv("DATABASE_URL")
	if databaseURL == "" {
		return nil, fmt.Errorf("DATABASE_URL environment variable is not set")
	}

	config, err := pgxpool.ParseConfig(databaseURL)
	if err != nil {
		return nil, fmt.Errorf("failed to parse database URL: %w", err)
	}

	configurePoolConfig(config)

	pool, err := pgxpool.NewWithConfig(ctx, config)
	if err != nil {
		return nil, fmt.Errorf("failed to create connection pool: %w", err)
	}

	// Test connection
	if err := pool.Ping(ctx); err != nil {
		pool.Close()
		return nil, fmt.Errorf("failed to ping database: %w", err)
	}

	slog.Info("Database connection pool created successfully",
		"application_name", config.ConnConfig.RuntimeParams["application_name"],
		"max_conns", config.MaxConns,
		"min_conns", config.MinConns,
		"statement_timeout", config.ConnConfig.RuntimeParams["statement_timeout"],
		"lock_timeout", config.ConnConfig.RuntimeParams["lock_timeout"])
	return &Pool{pool: pool}, nil
}

// configurePoolConfig applies pool settings without opening a connection.
// Keeping this separate also makes the environment contract easy to exercise
// in focused unit tests.
func configurePoolConfig(config *pgxpool.Config) {
	maxConns := envInt("DB_MAX_CONNS", defaultMaxConns)
	minConns := envInt("DB_MIN_CONNS", defaultMinConns)
	if minConns > maxConns {
		// pgxpool rejects MinConns > MaxConns; keep the pool valid.
		minConns = maxConns
	}
	config.MaxConns = int32(maxConns)
	config.MinConns = int32(minConns)
	config.MaxConnLifetime = envDuration("DB_MAX_CONN_LIFETIME", defaultMaxConnLifetime)
	config.MaxConnIdleTime = envDuration("DB_MAX_CONN_IDLE_TIME", defaultMaxConnIdleTime)
	config.HealthCheckPeriod = envDuration("DB_HEALTH_CHECK_PERIOD", defaultHealthCheckPeriod)

	if config.ConnConfig.RuntimeParams == nil {
		config.ConnConfig.RuntimeParams = make(map[string]string)
	}
	config.ConnConfig.RuntimeParams["application_name"] = envString("DB_APPLICATION_NAME", defaultApplicationName)
	config.ConnConfig.RuntimeParams["statement_timeout"] = strconv.FormatInt(envDuration("DB_STATEMENT_TIMEOUT", defaultStatementTimeout).Milliseconds(), 10)
	config.ConnConfig.RuntimeParams["lock_timeout"] = strconv.FormatInt(envDuration("DB_LOCK_TIMEOUT", defaultLockTimeout).Milliseconds(), 10)
}

// envInt reads an integer from the environment, falling back to def if unset or invalid.
func envInt(name string, def int) int {
	v := os.Getenv(name)
	if v == "" {
		return def
	}
	n, err := strconv.Atoi(v)
	if err != nil || n <= 0 || int64(n) > maxSupportedPoolConnections {
		return def
	}
	return n
}

// envDuration accepts Go duration strings (for example, "2s") and positive
// bare numbers interpreted as milliseconds.
func envDuration(name string, def time.Duration) time.Duration {
	v := strings.TrimSpace(os.Getenv(name))
	if v == "" {
		return def
	}
	if d, err := time.ParseDuration(v); err == nil && d > 0 {
		return d
	}
	if n, err := strconv.ParseInt(v, 10, 64); err == nil && n > 0 {
		return time.Duration(n) * time.Millisecond
	}
	return def
}

func envString(name, def string) string {
	if v := strings.TrimSpace(os.Getenv(name)); v != "" {
		return v
	}
	return def
}

// HealthCheck verifies the database connection is healthy
func (p *Pool) HealthCheck(ctx context.Context) error {
	return p.pool.Ping(ctx)
}

// Stats returns a point-in-time snapshot of pool counters for observability.
func (p *Pool) Stats() *pgxpool.Stat {
	return p.pool.Stat()
}

// Close closes the connection pool
func (p *Pool) Close() {
	p.pool.Close()
	slog.Info("Database connection pool closed")
}

// Query executes a query and returns rows
func (p *Pool) Query(ctx context.Context, sql string, args ...interface{}) (pgx.Rows, error) {
	return p.pool.Query(ctx, sql, args...)
}

// QueryRow executes a query and returns a single row
func (p *Pool) QueryRow(ctx context.Context, sql string, args ...interface{}) pgx.Row {
	return p.pool.QueryRow(ctx, sql, args...)
}

// Exec executes a command
func (p *Pool) Exec(ctx context.Context, sql string, args ...interface{}) error {
	_, err := p.pool.Exec(ctx, sql, args...)
	return err
}

// Begin starts a transaction
func (p *Pool) Begin(ctx context.Context) (pgx.Tx, error) {
	return p.pool.Begin(ctx)
}

// SendBatch sends a batch of queries
func (p *Pool) SendBatch(ctx context.Context, b *pgx.Batch) pgx.BatchResults {
	return p.pool.SendBatch(ctx, b)
}
