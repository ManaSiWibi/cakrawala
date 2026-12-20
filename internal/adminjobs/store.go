package adminjobs

import (
	"context"
	"encoding/json"
	"errors"
	"time"

	"github.com/cakrawala/internal/db"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"
)

// Store persists job metadata. Implementations must never receive process
// output or error text.
type Store interface {
	// Insert records a new running job; ErrBusy if another job is active.
	Insert(ctx context.Context, id, jobType string, params json.RawMessage) (Job, error)
	// MarkCancelling moves a running job to cancelling (no-op otherwise).
	MarkCancelling(ctx context.Context, id string) error
	// Finish sets a terminal status, finish time and exit code.
	Finish(ctx context.Context, id, status string, exitCode *int) error
	// FailStale marks every running/cancelling job failed (process restart).
	FailStale(ctx context.Context) error
	Get(ctx context.Context, id string) (Job, error)
	List(ctx context.Context, limit int) ([]Job, error)
	Status(ctx context.Context) (Status, error)
}

// PGStore is the PostgreSQL Store backed by the shared pool.
type PGStore struct{ pool *db.Pool }

// NewPGStore returns a Store using the admin_jobs table (migration 035).
func NewPGStore(pool *db.Pool) *PGStore { return &PGStore{pool: pool} }

const jobColumns = `job_id::text, job_type, parameters::text, status, started_at, finished_at, exit_code`

func scanJob(row pgx.Row) (Job, error) {
	var j Job
	var params string
	var exit *int32
	if err := row.Scan(&j.ID, &j.Type, &params, &j.Status, &j.StartedAt, &j.FinishedAt, &exit); err != nil {
		return Job{}, err
	}
	j.Parameters = json.RawMessage(params)
	if exit != nil {
		v := int(*exit)
		j.ExitCode = &v
	}
	return j, nil
}

func (s *PGStore) Insert(ctx context.Context, id, jobType string, params json.RawMessage) (Job, error) {
	j, err := scanJob(s.pool.QueryRow(ctx,
		`INSERT INTO admin_jobs (job_id, job_type, parameters, status)
		 VALUES ($1::text::uuid, $2, $3::text::jsonb, 'running')
		 RETURNING `+jobColumns, id, jobType, string(params)))
	var pgErr *pgconn.PgError
	if errors.As(err, &pgErr) && pgErr.Code == "23505" {
		return Job{}, ErrBusy
	}
	return j, err
}

func (s *PGStore) MarkCancelling(ctx context.Context, id string) error {
	return s.pool.Exec(ctx, `UPDATE admin_jobs SET status = 'cancelling' WHERE job_id = $1::text::uuid AND status = 'running'`, id)
}

func (s *PGStore) Finish(ctx context.Context, id, status string, exitCode *int) error {
	var exit *int32
	if exitCode != nil {
		v := int32(*exitCode)
		exit = &v
	}
	return s.pool.Exec(ctx,
		`UPDATE admin_jobs SET status = $2, finished_at = NOW(), exit_code = $3
		 WHERE job_id = $1::text::uuid AND status IN ('running', 'cancelling')`, id, status, exit)
}

func (s *PGStore) FailStale(ctx context.Context) error {
	return s.pool.Exec(ctx,
		`UPDATE admin_jobs SET status = 'failed', finished_at = NOW() WHERE status IN ('running', 'cancelling')`)
}

func (s *PGStore) Get(ctx context.Context, id string) (Job, error) {
	j, err := scanJob(s.pool.QueryRow(ctx, `SELECT `+jobColumns+` FROM admin_jobs WHERE job_id = $1::text::uuid`, id))
	if errors.Is(err, pgx.ErrNoRows) {
		return Job{}, ErrNotFound
	}
	return j, err
}

func (s *PGStore) List(ctx context.Context, limit int) ([]Job, error) {
	rows, err := s.pool.Query(ctx, `SELECT `+jobColumns+` FROM admin_jobs ORDER BY started_at DESC, job_id LIMIT $1`, limit)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	jobs := []Job{}
	for rows.Next() {
		j, err := scanJob(rows)
		if err != nil {
			return nil, err
		}
		jobs = append(jobs, j)
	}
	return jobs, rows.Err()
}

func (s *PGStore) Status(ctx context.Context) (Status, error) {
	var st Status
	since := time.Now().Add(-24 * time.Hour)
	err := s.pool.QueryRow(ctx, `SELECT
		(SELECT COUNT(*) FROM services WHERE inactive_at IS NULL),
		(SELECT COUNT(*) FROM hosts),
		(SELECT COUNT(*) FROM base_domains),
		(SELECT COUNT(*) FROM services WHERE last_seen >= $1),
		(SELECT COUNT(*) FROM dns_records WHERE last_resolved >= $1),
		(SELECT COUNT(*) FROM base_domains WHERE first_seen >= $1),
		(SELECT COUNT(*) FROM scanner_ingest_failures WHERE failed_at >= $1),
		(SELECT COUNT(*) FROM grabber_ingest_failures WHERE failed_at >= $1)`, since).Scan(
		&st.ActiveServices, &st.Hosts, &st.Domains, &st.Services24h, &st.DNSRecords24h,
		&st.Domains24h, &st.ScannerFailures24h, &st.GrabberFailures24h)
	return st, err
}
