package db

import (
	"context"
	"fmt"
	"os"
	"strconv"
	"time"

	"log/slog"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"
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

	// Grabber/scanner run up to 100-200 concurrent workers against this pool; leaving
	// MaxConns at pgxpool's default (runtime.NumCPU(), min 4) causes heavy contention.
	// DB_MAX_CONNS / DB_MIN_CONNS let each binary size the pool for its own worker count.
	config.MaxConns = int32(envInt("DB_MAX_CONNS", 50))
	config.MinConns = int32(envInt("DB_MIN_CONNS", 2))
	config.MaxConnLifetime = 30 * time.Minute
	config.MaxConnIdleTime = 5 * time.Minute
	config.HealthCheckPeriod = 1 * time.Minute

	pool, err := pgxpool.NewWithConfig(ctx, config)
	if err != nil {
		return nil, fmt.Errorf("failed to create connection pool: %w", err)
	}

	// Test connection
	if err := pool.Ping(ctx); err != nil {
		pool.Close()
		return nil, fmt.Errorf("failed to ping database: %w", err)
	}

	slog.Info("Database connection pool created successfully", "max_conns", config.MaxConns, "min_conns", config.MinConns)
	return &Pool{pool: pool}, nil
}

// envInt reads an integer from the environment, falling back to def if unset or invalid.
func envInt(name string, def int) int {
	v := os.Getenv(name)
	if v == "" {
		return def
	}
	n, err := strconv.Atoi(v)
	if err != nil || n <= 0 {
		return def
	}
	return n
}

// HealthCheck verifies the database connection is healthy
func (p *Pool) HealthCheck(ctx context.Context) error {
	return p.pool.Ping(ctx)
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
