package adminjobs

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"syscall"
	"testing"
	"time"
)

func TestParseRequestAccepts(t *testing.T) {
	cases := []struct {
		typ, params string
		flags       []string
	}{
		{TypeResolver, `{"workers":50,"skip_recent_days":0,"only_new":true}`,
			[]string{"-workers=50", "-skip-recent-days=0", "-only-new=true"}},
		{TypeScanner, `{"days":3,"workers":100,"ports":"443, 80,443","transport":"udp","tld":"Go.ID"}`,
			[]string{"-days=3", "-workers=100", "-ports=443,80", "-transport=udp", "-tld=go.id"}},
		{TypeGrabber, `{"protocols":["http","tls","http"],"days":7,"workers":1,"rescan":true}`,
			[]string{"-protocol=http,tls", "-days=7", "-workers=1", "-rescan=true"}},
	}
	for _, c := range cases {
		plan, err := ParseRequest(c.typ, json.RawMessage(c.params))
		if err != nil {
			t.Fatalf("%s: %v", c.typ, err)
		}
		if strings.Join(plan.Flags, " ") != strings.Join(c.flags, " ") {
			t.Fatalf("%s flags = %v, want %v", c.typ, plan.Flags, c.flags)
		}
	}
}

func TestParseRequestRejects(t *testing.T) {
	long := strings.Repeat("a", 254)
	ports33 := make([]string, 33)
	for i := range ports33 {
		ports33[i] = "1" + string(rune('0'+i/10)) + string(rune('0'+i%10))
	}
	cases := []struct{ name, typ, params string }{
		{"unknown type", "shell", `{}`},
		{"null params", TypeResolver, `null`},
		{"unknown field", TypeResolver, `{"workers":1,"skip_recent_days":0,"only_new":false,"domains":"/etc/passwd"}`},
		{"resolver workers 0", TypeResolver, `{"workers":0,"skip_recent_days":0}`},
		{"resolver workers 201", TypeResolver, `{"workers":201,"skip_recent_days":0}`},
		{"resolver skip 31", TypeResolver, `{"workers":1,"skip_recent_days":31}`},
		{"resolver missing workers", TypeResolver, `{"skip_recent_days":1}`},
		{"wrong type", TypeResolver, `{"workers":"5","skip_recent_days":1}`},
		{"trailing", TypeResolver, `{"workers":1,"skip_recent_days":1}{}`},
		{"scanner empty ports", TypeScanner, `{"days":1,"workers":1,"ports":"","transport":"tcp"}`},
		{"scanner range", TypeScanner, `{"days":1,"workers":1,"ports":"1-1000","transport":"tcp"}`},
		{"scanner port 0", TypeScanner, `{"days":1,"workers":1,"ports":"0","transport":"tcp"}`},
		{"scanner port 65536", TypeScanner, `{"days":1,"workers":1,"ports":"65536","transport":"tcp"}`},
		{"scanner empty entry", TypeScanner, `{"days":1,"workers":1,"ports":"80,,443","transport":"tcp"}`},
		{"scanner 33 ports", TypeScanner, `{"days":1,"workers":1,"ports":"` + strings.Join(ports33, ",") + `","transport":"tcp"}`},
		{"scanner transport", TypeScanner, `{"days":1,"workers":1,"ports":"80","transport":"sctp"}`},
		{"scanner days 8", TypeScanner, `{"days":8,"workers":1,"ports":"80","transport":"tcp"}`},
		{"scanner workers 101", TypeScanner, `{"days":1,"workers":101,"ports":"80","transport":"tcp"}`},
		{"scanner tld flag", TypeScanner, `{"days":1,"workers":1,"ports":"80","transport":"tcp","tld":"-rescan"}`},
		{"scanner tld space", TypeScanner, `{"days":1,"workers":1,"ports":"80","transport":"tcp","tld":"a b"}`},
		{"scanner tld long", TypeScanner, `{"days":1,"workers":1,"ports":"80","transport":"tcp","tld":"` + long + `"}`},
		{"scanner host-ids", TypeScanner, `{"days":1,"workers":1,"ports":"80","transport":"tcp","host_ids":"1"}`},
		{"grabber all", TypeGrabber, `{"protocols":["all"],"days":1,"workers":1}`},
		{"grabber https", TypeGrabber, `{"protocols":["https"],"days":1,"workers":1}`},
		{"grabber empty", TypeGrabber, `{"protocols":[],"days":1,"workers":1}`},
		{"grabber four", TypeGrabber, `{"protocols":["http","tls","ssh","ftp"],"days":1,"workers":1}`},
		{"grabber comma", TypeGrabber, `{"protocols":["http,tls"],"days":1,"workers":1}`},
		{"grabber host", TypeGrabber, `{"protocols":["http"],"days":1,"workers":1,"host":"x"}`},
		{"grabber days 0", TypeGrabber, `{"protocols":["http"],"days":0,"workers":1}`},
		{"grabber workers 101", TypeGrabber, `{"protocols":["http"],"days":1,"workers":101}`},
	}
	for _, c := range cases {
		_, err := ParseRequest(c.typ, json.RawMessage(c.params))
		var verr *ValidationError
		if !errors.As(err, &verr) {
			t.Errorf("%s: err = %v, want ValidationError", c.name, err)
		}
	}
}

func TestDedupedProtocolsCountTowardLimit(t *testing.T) {
	if _, err := ParseRequest(TypeGrabber, json.RawMessage(`{"protocols":["http","http","http","tls"],"days":1,"workers":1}`)); err != nil {
		t.Fatalf("duplicates should collapse: %v", err)
	}
}

// ---- lifecycle with fakes ----

type memStore struct {
	mu   sync.Mutex
	jobs map[string]*Job
	ord  []string
}

func newMemStore() *memStore { return &memStore{jobs: map[string]*Job{}} }

func (s *memStore) Insert(_ context.Context, id, typ string, p json.RawMessage) (Job, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	for _, j := range s.jobs {
		if j.Status == StatusRunning || j.Status == StatusCancelling {
			return Job{}, ErrBusy
		}
	}
	j := &Job{ID: id, Type: typ, Parameters: p, Status: StatusRunning, StartedAt: time.Now()}
	s.jobs[id] = j
	s.ord = append(s.ord, id)
	return *j, nil
}
func (s *memStore) MarkCancelling(_ context.Context, id string) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if j := s.jobs[id]; j != nil && j.Status == StatusRunning {
		j.Status = StatusCancelling
	}
	return nil
}
func (s *memStore) Finish(_ context.Context, id, st string, exit *int) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if j := s.jobs[id]; j != nil && (j.Status == StatusRunning || j.Status == StatusCancelling) {
		now := time.Now()
		j.Status, j.FinishedAt, j.ExitCode = st, &now, exit
	}
	return nil
}
func (s *memStore) FailStale(context.Context) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	for _, j := range s.jobs {
		if j.Status == StatusRunning || j.Status == StatusCancelling {
			j.Status = StatusFailed
		}
	}
	return nil
}
func (s *memStore) Get(_ context.Context, id string) (Job, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if j := s.jobs[id]; j != nil {
		return *j, nil
	}
	return Job{}, ErrNotFound
}
func (s *memStore) List(_ context.Context, limit int) ([]Job, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	out := []Job{}
	for i := len(s.ord) - 1; i >= 0 && len(out) < limit; i-- {
		out = append(out, *s.jobs[s.ord[i]])
	}
	return out, nil
}
func (s *memStore) Status(context.Context) (Status, error) { return Status{Hosts: 7}, nil }

type fakeProc struct {
	mu       sync.Mutex
	signals  []syscall.Signal
	exit     chan int
	ignoreTm bool // survive SIGTERM until SIGKILL
}

func (p *fakeProc) Signal(sig syscall.Signal) error {
	p.mu.Lock()
	p.signals = append(p.signals, sig)
	p.mu.Unlock()
	if sig == syscall.SIGKILL || (sig == syscall.SIGTERM && !p.ignoreTm) {
		select {
		case p.exit <- -1:
		default:
		}
	}
	return nil
}
func (p *fakeProc) Wait() int { return <-p.exit }
func (p *fakeProc) sigs() []syscall.Signal {
	p.mu.Lock()
	defer p.mu.Unlock()
	return append([]syscall.Signal(nil), p.signals...)
}

func testManager(t *testing.T, ignoreTerm bool) (*Manager, *memStore, *fakeProc, *Spec) {
	t.Helper()
	dir := t.TempDir()
	for _, n := range []string{"resolver", "scanner", "grabber", "zgrab2"} {
		if err := os.WriteFile(filepath.Join(dir, n), []byte("#!/bin/sh\n"), 0o755); err != nil {
			t.Fatal(err)
		}
	}
	domains := filepath.Join(dir, "domains.txt")
	if err := os.WriteFile(domains, []byte("example.com\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	st := newMemStore()
	m := NewManager(Config{
		BinDir: dir, DomainsFile: domains, WorkDir: dir, DatabaseURL: "postgres://x", IPInfoDB: "/db.mmdb",
		PathEnv: dir, DBMaxConns: 10, DBMinConns: 1, GracePeriod: 50 * time.Millisecond,
	}, st)
	proc := &fakeProc{exit: make(chan int, 1), ignoreTm: ignoreTerm}
	var spec Spec
	m.start = func(s Spec) (Process, error) { spec = s; return proc, nil }
	return m, st, proc, &spec
}

func waitStatus(t *testing.T, st *memStore, id, want string) Job {
	t.Helper()
	deadline := time.Now().Add(2 * time.Second)
	for time.Now().Before(deadline) {
		j, _ := st.Get(context.Background(), id)
		if j.Status == want {
			return j
		}
		time.Sleep(5 * time.Millisecond)
	}
	j, _ := st.Get(context.Background(), id)
	t.Fatalf("job status = %s, want %s", j.Status, want)
	return j
}

const resolverJSON = `{"workers":5,"skip_recent_days":1,"only_new":false}`

func TestStartBuildsFixedCommandAndEnv(t *testing.T) {
	m, st, proc, spec := testManager(t, false)
	t.Setenv("LD_PRELOAD", "/evil.so")
	job, err := m.Start(context.Background(), TypeResolver, json.RawMessage(resolverJSON))
	if err != nil {
		t.Fatal(err)
	}
	if filepath.Base(spec.Path) != "resolver" {
		t.Fatalf("path = %s", spec.Path)
	}
	if !strings.HasPrefix(spec.Args[len(spec.Args)-1], "-domains=") {
		t.Fatalf("args = %v", spec.Args)
	}
	env := strings.Join(spec.Env, "\n")
	for _, want := range []string{"DB_MAX_CONNS=10", "DB_MIN_CONNS=1", "IPINFO_DB=/db.mmdb", "DATABASE_URL=postgres://x"} {
		if !strings.Contains(env, want) {
			t.Errorf("env missing %s", want)
		}
	}
	if strings.Contains(env, "LD_PRELOAD") {
		t.Error("parent environment leaked")
	}
	proc.exit <- 0
	j := waitStatus(t, st, job.ID, StatusSucceeded)
	if j.ExitCode == nil || *j.ExitCode != 0 || j.FinishedAt == nil {
		t.Fatalf("job = %+v", j)
	}
}

func TestNonZeroExitFailsAndSlotFrees(t *testing.T) {
	m, st, proc, _ := testManager(t, false)
	job, err := m.Start(context.Background(), TypeResolver, json.RawMessage(resolverJSON))
	if err != nil {
		t.Fatal(err)
	}
	proc.exit <- 3
	j := waitStatus(t, st, job.ID, StatusFailed)
	if *j.ExitCode != 3 {
		t.Fatalf("exit = %d", *j.ExitCode)
	}
	m.mu.Lock()
	deadline := time.Now().Add(time.Second)
	for m.active != nil && time.Now().Before(deadline) {
		m.mu.Unlock()
		time.Sleep(5 * time.Millisecond)
		m.mu.Lock()
	}
	busy := m.active != nil
	m.mu.Unlock()
	if busy {
		t.Fatal("slot not freed")
	}
}

func TestOneJobAtATime(t *testing.T) {
	m, _, proc, _ := testManager(t, false)
	if _, err := m.Start(context.Background(), TypeResolver, json.RawMessage(resolverJSON)); err != nil {
		t.Fatal(err)
	}
	if _, err := m.Start(context.Background(), TypeResolver, json.RawMessage(resolverJSON)); !errors.Is(err, ErrBusy) {
		t.Fatalf("err = %v, want ErrBusy", err)
	}
	proc.exit <- 0
}

func TestCancelGraceful(t *testing.T) {
	m, st, proc, _ := testManager(t, false)
	job, _ := m.Start(context.Background(), TypeResolver, json.RawMessage(resolverJSON))
	if _, err := m.Cancel(context.Background(), job.ID); err != nil {
		t.Fatal(err)
	}
	j := waitStatus(t, st, job.ID, StatusCancelled)
	if j.FinishedAt == nil {
		t.Fatal("no finish time")
	}
	if got := proc.sigs(); len(got) != 1 || got[0] != syscall.SIGTERM {
		t.Fatalf("signals = %v", got)
	}
	if _, err := m.Cancel(context.Background(), job.ID); !errors.Is(err, ErrNotRunning) {
		t.Fatalf("second cancel err = %v", err)
	}
}

func TestCancelEscalatesToKill(t *testing.T) {
	m, st, proc, _ := testManager(t, true)
	job, _ := m.Start(context.Background(), TypeResolver, json.RawMessage(resolverJSON))
	if _, err := m.Cancel(context.Background(), job.ID); err != nil {
		t.Fatal(err)
	}
	waitStatus(t, st, job.ID, StatusCancelled)
	got := proc.sigs()
	if len(got) != 2 || got[0] != syscall.SIGTERM || got[1] != syscall.SIGKILL {
		t.Fatalf("signals = %v", got)
	}
}

func TestCancelErrors(t *testing.T) {
	m, st, proc, _ := testManager(t, false)
	if _, err := m.Cancel(context.Background(), "00000000-0000-4000-8000-000000000000"); !errors.Is(err, ErrNotFound) {
		t.Fatalf("err = %v", err)
	}
	job, _ := m.Start(context.Background(), TypeResolver, json.RawMessage(resolverJSON))
	proc.exit <- 0
	waitStatus(t, st, job.ID, StatusSucceeded)
	if _, err := m.Cancel(context.Background(), job.ID); !errors.Is(err, ErrNotRunning) {
		t.Fatalf("err = %v", err)
	}
}

func TestRecoverMarksStaleFailed(t *testing.T) {
	m, st, _, _ := testManager(t, false)
	st.jobs["a"] = &Job{ID: "a", Status: StatusRunning}
	if err := m.Recover(context.Background()); err != nil {
		t.Fatal(err)
	}
	if st.jobs["a"].Status != StatusFailed {
		t.Fatal("stale job not failed")
	}
}

func TestUnavailablePrerequisites(t *testing.T) {
	m, st, _, _ := testManager(t, false)
	m.cfg.DomainsFile = filepath.Join(t.TempDir(), "missing.txt")
	if _, err := m.Start(context.Background(), TypeResolver, json.RawMessage(resolverJSON)); !errors.Is(err, ErrUnavailable) {
		t.Fatalf("resolver err = %v", err)
	}
	m.cfg.PathEnv, m.cfg.Zgrab2Path = t.TempDir(), ""
	if _, err := m.Start(context.Background(), TypeGrabber, json.RawMessage(`{"protocols":["http"],"days":1,"workers":1}`)); !errors.Is(err, ErrUnavailable) {
		t.Fatalf("grabber err = %v", err)
	}
	if len(st.jobs) != 0 {
		t.Fatal("unavailable job must not be persisted")
	}
}

func TestStartFailureRecordedFailed(t *testing.T) {
	m, st, _, _ := testManager(t, false)
	m.start = func(Spec) (Process, error) { return nil, errors.New("boom /secret/path") }
	_, err := m.Start(context.Background(), TypeResolver, json.RawMessage(resolverJSON))
	if !errors.Is(err, ErrStartFailed) || strings.Contains(err.Error(), "secret") {
		t.Fatalf("err = %v", err)
	}
	for _, j := range st.jobs {
		if j.Status != StatusFailed {
			t.Fatalf("status = %s", j.Status)
		}
	}
}

// ---- HTTP ----

func do(h http.Handler, method, path, token, body string) *httptest.ResponseRecorder {
	req := httptest.NewRequest(method, path, strings.NewReader(body))
	if token != "" {
		req.Header.Set("Authorization", "Bearer "+token)
	}
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	return rec
}

func TestHandlerAuth(t *testing.T) {
	m, _, _, _ := testManager(t, false)
	if rec := do(NewHandler(m, ""), "GET", "/admin/status", "anything", ""); rec.Code != 503 {
		t.Fatalf("no token configured: %d", rec.Code)
	}
	h := NewHandler(m, "s3cret")
	if rec := do(h, "GET", "/admin/status", "", ""); rec.Code != 401 {
		t.Fatalf("missing: %d", rec.Code)
	}
	if rec := do(h, "GET", "/admin/status", "wrong", ""); rec.Code != 401 {
		t.Fatalf("wrong: %d", rec.Code)
	}
	if rec := do(h, "POST", "/admin/jobs", "wrong", resolverBody()); rec.Code != 401 {
		t.Fatalf("wrong post: %d", rec.Code)
	}
	if rec := do(h, "GET", "/admin/status", "s3cret", ""); rec.Code != 200 || !strings.Contains(rec.Body.String(), `"hosts":7`) {
		t.Fatalf("ok: %d %s", rec.Code, rec.Body.String())
	}
}

func resolverBody() string { return `{"type":"resolver","parameters":` + resolverJSON + `}` }

func TestHandlerJobFlow(t *testing.T) {
	m, st, proc, _ := testManager(t, false)
	h := NewHandler(m, "tok")

	if rec := do(h, "POST", "/admin/jobs", "tok", `{"type":"scanner","parameters":{"days":1,"workers":1,"ports":"1-65535","transport":"tcp"}}`); rec.Code != 400 {
		t.Fatalf("invalid: %d", rec.Code)
	}
	rec := do(h, "POST", "/admin/jobs", "tok", resolverBody())
	if rec.Code != 201 {
		t.Fatalf("create: %d %s", rec.Code, rec.Body.String())
	}
	var job Job
	if err := json.Unmarshal(rec.Body.Bytes(), &job); err != nil || job.Status != StatusRunning {
		t.Fatalf("job = %+v err=%v", job, err)
	}
	if rec := do(h, "POST", "/admin/jobs", "tok", resolverBody()); rec.Code != 409 {
		t.Fatalf("busy: %d", rec.Code)
	}
	if rec := do(h, "GET", "/admin/jobs?limit=1000", "tok", ""); rec.Code != 400 {
		t.Fatalf("limit: %d", rec.Code)
	}
	rec = do(h, "GET", "/admin/jobs?limit=5", "tok", "")
	if rec.Code != 200 || !strings.Contains(rec.Body.String(), job.ID) {
		t.Fatalf("list: %d %s", rec.Code, rec.Body.String())
	}
	if rec := do(h, "POST", "/admin/jobs/not-a-uuid/cancel", "tok", ""); rec.Code != 404 {
		t.Fatalf("bad id: %d", rec.Code)
	}
	if rec := do(h, "POST", "/admin/jobs/00000000-0000-4000-8000-000000000000/cancel", "tok", ""); rec.Code != 404 {
		t.Fatalf("unknown: %d", rec.Code)
	}
	if rec := do(h, "POST", "/admin/jobs/"+job.ID+"/cancel", "tok", ""); rec.Code != 202 {
		t.Fatalf("cancel: %d", rec.Code)
	}
	waitStatus(t, st, job.ID, StatusCancelled)
	_ = proc
	if rec := do(h, "POST", "/admin/jobs/"+job.ID+"/cancel", "tok", ""); rec.Code != 409 {
		t.Fatalf("recancel: %d", rec.Code)
	}
}
