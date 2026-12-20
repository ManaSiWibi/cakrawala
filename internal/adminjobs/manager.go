package adminjobs

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"log/slog"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"sync"
	"syscall"
	"time"
)

// Config holds the server-fixed execution environment. None of it is
// influenced by requests.
type Config struct {
	// BinDir contains the resolver, scanner and grabber executables.
	BinDir string
	// DomainsFile is the fixed resolver input.
	DomainsFile string
	// WorkDir is the child's working directory, HOME and TMPDIR.
	WorkDir string
	// Env names forwarded verbatim from the API's environment to every child
	// (values are never taken from requests).
	DatabaseURL string
	IPInfoDB    string
	// Zgrab2Path is the zgrab2 executable required by the grabber; empty means
	// "zgrab2" resolved through PATH.
	Zgrab2Path string
	// NaabuPath is forwarded to the scanner for compatibility; may be empty.
	NaabuPath string
	// PathEnv is the PATH given to children.
	PathEnv string
	// DBMaxConns/DBMinConns bound each child's own pgx pool so jobs cannot
	// compete with the API pool.
	DBMaxConns int
	DBMinConns int
	// GracePeriod is how long a job gets after SIGTERM before SIGKILL.
	GracePeriod time.Duration
	// MaxRuntime force-terminates (status failed) a job that runs too long;
	// zero disables the limit.
	MaxRuntime time.Duration
}

// ConfigFromEnv builds the Config from the API's environment:
// ADMIN_JOB_BIN_DIR (default /usr/local/libexec/cakrawala),
// ADMIN_JOB_DOMAINS_FILE (default /app/domains.txt), ADMIN_JOB_WORK_DIR
// (default os.TempDir()), DATABASE_URL, IPINFO_DB, ZGRAB2_PATH, NAABU_PATH, PATH.
func ConfigFromEnv() Config {
	get := func(k, def string) string {
		if v := os.Getenv(k); v != "" {
			return v
		}
		return def
	}
	return Config{
		BinDir:      get("ADMIN_JOB_BIN_DIR", "/usr/local/libexec/cakrawala"),
		DomainsFile: get("ADMIN_JOB_DOMAINS_FILE", "/app/domains.txt"),
		WorkDir:     get("ADMIN_JOB_WORK_DIR", os.TempDir()),
		DatabaseURL: os.Getenv("DATABASE_URL"),
		IPInfoDB:    os.Getenv("IPINFO_DB"),
		Zgrab2Path:  os.Getenv("ZGRAB2_PATH"),
		NaabuPath:   os.Getenv("NAABU_PATH"),
		PathEnv:     get("PATH", "/usr/local/bin:/usr/bin:/bin"),
		DBMaxConns:  10,
		DBMinConns:  1,
		GracePeriod: 30 * time.Second,
		MaxRuntime:  24 * time.Hour,
	}
}

const statusTTL = 10 * time.Second

// Manager runs at most one allowlisted job at a time.
type Manager struct {
	cfg   Config
	store Store
	start Starter

	mu     sync.Mutex
	active *activeJob

	statusMu  sync.Mutex
	statusAt  time.Time
	statusVal Status
}

type activeJob struct {
	id          string
	jobType     string
	proc        Process
	exited      bool
	terminating bool
	cancelled   bool // operator asked for cancellation
	timers      []*time.Timer
	done        chan struct{}
}

// NewManager builds a Manager over store. Call Recover once at startup.
func NewManager(cfg Config, store Store) *Manager {
	if cfg.GracePeriod <= 0 {
		cfg.GracePeriod = 30 * time.Second
	}
	return &Manager{cfg: cfg, store: store, start: startExec}
}

// Recover marks jobs left running by a previous process as failed. Call once
// at startup, before serving requests.
func (m *Manager) Recover(ctx context.Context) error { return m.store.FailStale(ctx) }

// Status returns the dashboard summary, cached briefly because it scans
// large tables.
func (m *Manager) Status(ctx context.Context) (Status, error) {
	m.statusMu.Lock()
	defer m.statusMu.Unlock()
	if !m.statusAt.IsZero() && time.Since(m.statusAt) < statusTTL {
		return m.statusVal, nil
	}
	st, err := m.store.Status(ctx)
	if err != nil {
		return Status{}, err
	}
	m.statusVal, m.statusAt = st, time.Now()
	return st, nil
}

// List returns the newest jobs; limit is clamped to 1..100 (default 20).
func (m *Manager) List(ctx context.Context, limit int) ([]Job, error) {
	if limit <= 0 {
		limit = 20
	}
	if limit > 100 {
		limit = 100
	}
	return m.store.List(ctx, limit)
}

func newID() (string, error) {
	var b [16]byte
	if _, err := rand.Read(b[:]); err != nil {
		return "", err
	}
	b[6] = b[6]&0x0f | 0x40
	b[8] = b[8]&0x3f | 0x80
	h := hex.EncodeToString(b[:])
	return h[0:8] + "-" + h[8:12] + "-" + h[12:16] + "-" + h[16:20] + "-" + h[20:], nil
}

// spec builds the command for a validated plan, verifying prerequisites.
func (m *Manager) spec(plan Plan) (Spec, error) {
	bin := filepath.Join(m.cfg.BinDir, plan.Type)
	if !isExecutable(bin) {
		return Spec{}, ErrUnavailable
	}
	args := append([]string(nil), plan.Flags...)
	env := []string{
		"PATH=" + m.cfg.PathEnv,
		"HOME=" + m.cfg.WorkDir,
		"TMPDIR=" + m.cfg.WorkDir,
		"DB_MAX_CONNS=" + strconv.Itoa(m.cfg.DBMaxConns),
		"DB_MIN_CONNS=" + strconv.Itoa(m.cfg.DBMinConns),
		"DB_APPLICATION_NAME=cakrawala-admin-" + plan.Type,
	}
	if m.cfg.DatabaseURL != "" {
		env = append(env, "DATABASE_URL="+m.cfg.DatabaseURL)
	}
	if m.cfg.IPInfoDB != "" {
		env = append(env, "IPINFO_DB="+m.cfg.IPInfoDB)
	}
	switch plan.Type {
	case TypeResolver:
		if st, err := os.Stat(m.cfg.DomainsFile); err != nil || !st.Mode().IsRegular() {
			return Spec{}, ErrUnavailable
		}
		args = append(args, "-domains="+m.cfg.DomainsFile)
	case TypeScanner:
		if m.cfg.NaabuPath != "" {
			env = append(env, "NAABU_PATH="+m.cfg.NaabuPath)
		}
	case TypeGrabber:
		z := m.cfg.Zgrab2Path
		if z == "" {
			z = "zgrab2"
		}
		if _, err := lookPath(z, m.cfg.PathEnv); err != nil {
			return Spec{}, ErrUnavailable
		}
		env = append(env, "ZGRAB2_PATH="+z)
	}
	return Spec{Path: bin, Args: args, Env: env, Dir: m.cfg.WorkDir}, nil
}

func isExecutable(path string) bool {
	st, err := os.Stat(path)
	return err == nil && st.Mode().IsRegular() && st.Mode().Perm()&0o111 != 0
}

// lookPath resolves name against the given PATH list (not the process PATH).
func lookPath(name, pathEnv string) (string, error) {
	if filepath.IsAbs(name) || filepath.Dir(name) != "." {
		if isExecutable(name) {
			return name, nil
		}
		return "", exec.ErrNotFound
	}
	for _, dir := range filepath.SplitList(pathEnv) {
		if dir == "" {
			continue
		}
		if p := filepath.Join(dir, name); isExecutable(p) {
			return p, nil
		}
	}
	return "", exec.ErrNotFound
}

// Start validates the request and launches the job. Errors: *ValidationError,
// ErrUnavailable, ErrBusy, ErrStartFailed.
func (m *Manager) Start(ctx context.Context, jobType string, rawParams json.RawMessage) (Job, error) {
	plan, err := ParseRequest(jobType, rawParams)
	if err != nil {
		return Job{}, err
	}
	spec, err := m.spec(plan)
	if err != nil {
		return Job{}, err
	}
	id, err := newID()
	if err != nil {
		return Job{}, ErrStartFailed
	}

	m.mu.Lock()
	defer m.mu.Unlock()
	if m.active != nil {
		return Job{}, ErrBusy
	}
	job, err := m.store.Insert(ctx, id, plan.Type, plan.Params)
	if err != nil {
		if err == ErrBusy {
			return Job{}, ErrBusy
		}
		slog.Error("admin job insert failed", "type", plan.Type)
		return Job{}, ErrStartFailed
	}
	proc, err := m.start(spec)
	if err != nil {
		slog.Error("admin job start failed", "job_id", id, "type", plan.Type)
		m.finishDetached(id, StatusFailed, nil)
		return Job{}, ErrStartFailed
	}
	a := &activeJob{id: id, jobType: plan.Type, proc: proc, done: make(chan struct{})}
	m.active = a
	if m.cfg.MaxRuntime > 0 {
		a.timers = append(a.timers, time.AfterFunc(m.cfg.MaxRuntime, func() { m.terminate(a, false) }))
	}
	slog.Info("admin job started", "job_id", id, "type", plan.Type)
	go m.supervise(a)
	return job, nil
}

func (m *Manager) finishDetached(id, status string, exit *int) {
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	if err := m.store.Finish(ctx, id, status, exit); err != nil {
		slog.Error("admin job finish failed", "job_id", id, "status", status)
	}
}

// supervise waits for the child, persists the outcome, then frees the slot.
func (m *Manager) supervise(a *activeJob) {
	code := a.proc.Wait()

	m.mu.Lock()
	a.exited = true
	for _, t := range a.timers {
		t.Stop()
	}
	status := StatusFailed
	switch {
	case a.cancelled:
		status = StatusCancelled
	case !a.terminating && code == 0:
		status = StatusSucceeded
	}
	m.mu.Unlock()

	var exit *int
	if code >= 0 {
		exit = &code
	}
	m.finishDetached(a.id, status, exit)

	m.mu.Lock()
	m.active = nil
	m.mu.Unlock()
	close(a.done)
	slog.Info("admin job finished", "job_id", a.id, "type", a.jobType, "status", status)
}

// terminate sends SIGTERM to the job's group and schedules SIGKILL. It reports
// false when the job already exited or is already terminating.
func (m *Manager) terminate(a *activeJob, byOperator bool) bool {
	m.mu.Lock()
	defer m.mu.Unlock()
	if a.exited || a.terminating {
		return false
	}
	a.terminating = true
	a.cancelled = byOperator
	_ = a.proc.Signal(syscall.SIGTERM)
	a.timers = append(a.timers, time.AfterFunc(m.cfg.GracePeriod, func() {
		m.mu.Lock()
		defer m.mu.Unlock()
		if !a.exited {
			_ = a.proc.Signal(syscall.SIGKILL)
		}
	}))
	return true
}

// Cancel gracefully stops the active job id. Errors: ErrNotFound,
// ErrNotRunning. Cancelling a job already being cancelled is a no-op that
// returns its current state.
func (m *Manager) Cancel(ctx context.Context, id string) (Job, error) {
	m.mu.Lock()
	a := m.active
	m.mu.Unlock()
	if a == nil || a.id != id {
		if _, err := m.store.Get(ctx, id); err != nil {
			return Job{}, err
		}
		return Job{}, ErrNotRunning
	}
	m.mu.Lock()
	already := a.terminating
	m.mu.Unlock()
	if !already && !m.terminate(a, true) {
		return Job{}, ErrNotRunning
	}
	if err := m.store.MarkCancelling(ctx, id); err != nil {
		slog.Error("admin job mark cancelling failed", "job_id", id)
	}
	return m.store.Get(ctx, id)
}

// Shutdown terminates the active job (recorded as failed) and waits for it,
// up to ctx. Call before closing the DB pool on API shutdown.
func (m *Manager) Shutdown(ctx context.Context) {
	m.mu.Lock()
	a := m.active
	m.mu.Unlock()
	if a == nil {
		return
	}
	m.terminate(a, false)
	select {
	case <-a.done:
	case <-ctx.Done():
	}
}
