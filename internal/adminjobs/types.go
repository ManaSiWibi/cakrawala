// Package adminjobs runs a small, fixed allowlist of Cakrawala pipeline jobs
// (resolver, scanner, grabber) on behalf of an authenticated operator.
//
// Safety properties:
//   - only validated, typed parameters are accepted; the command line is
//     assembled by the server from fixed binary paths and "-flag=value" tokens,
//   - the child process environment is built from scratch (nothing from the
//     request or the parent environment leaks through),
//   - stdin/stdout/stderr are /dev/null: process output is never captured,
//     stored or returned,
//   - at most one job runs at a time (enforced in memory and by a unique
//     partial index),
//   - cancellation is SIGTERM to the job's process group followed by SIGKILL
//     after a grace period.
package adminjobs

import (
	"encoding/json"
	"errors"
	"time"
)

// Job types.
const (
	TypeResolver = "resolver"
	TypeScanner  = "scanner"
	TypeGrabber  = "grabber"
)

// Job lifecycle states.
const (
	StatusRunning    = "running"
	StatusCancelling = "cancelling"
	StatusSucceeded  = "succeeded"
	StatusFailed     = "failed"
	StatusCancelled  = "cancelled"
)

var (
	// ErrBusy is returned when another job is already active.
	ErrBusy = errors.New("another job is already running")
	// ErrNotFound is returned for an unknown job id.
	ErrNotFound = errors.New("job not found")
	// ErrNotRunning is returned when cancelling a job that is not running.
	ErrNotRunning = errors.New("job is not running")
	// ErrUnavailable is returned when the job type cannot run on this server
	// (missing binary or input file).
	ErrUnavailable = errors.New("job type is not available on this server")
	// ErrStartFailed is returned when the process could not be spawned.
	ErrStartFailed = errors.New("failed to start job")
)

// ValidationError reports a rejected request. Its message never echoes
// caller-supplied values.
type ValidationError struct{ Msg string }

func (e *ValidationError) Error() string { return e.Msg }

// Job is the persisted/API representation of a job. It carries no process
// output or error text.
type Job struct {
	ID         string          `json:"id"`
	Type       string          `json:"type"`
	Parameters json.RawMessage `json:"parameters"`
	Status     string          `json:"status"`
	StartedAt  time.Time       `json:"started_at"`
	FinishedAt *time.Time      `json:"finished_at"`
	ExitCode   *int            `json:"exit_code"`
}

// Status is the dashboard summary returned by GET /admin/status.
type Status struct {
	ActiveServices     int64 `json:"active_services"`
	Hosts              int64 `json:"hosts"`
	Domains            int64 `json:"domains"`
	Services24h        int64 `json:"services_24h"`
	DNSRecords24h      int64 `json:"dns_records_24h"`
	Domains24h         int64 `json:"domains_24h"`
	ScannerFailures24h int64 `json:"scanner_failures_24h"`
	GrabberFailures24h int64 `json:"grabber_failures_24h"`
}
