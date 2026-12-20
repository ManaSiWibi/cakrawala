package adminjobs

import (
	"context"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/json"
	"errors"
	"io"
	"log/slog"
	"net/http"
	"strconv"
	"strings"
	"time"
)

const (
	maxRequestBody = 8 << 10
	requestTimeout = 10 * time.Second
)

// NewHandler serves the /admin/ API. Mount it at both "/admin/" and "/admin"
// (or just "/admin/"). With an empty token every request is answered 503;
// otherwise every request requires "Authorization: Bearer <token>" (constant
// time compare) and the 401 happens before routing, method or body handling.
//
//	GET  /admin/status
//	GET  /admin/jobs?limit=20
//	POST /admin/jobs                  {"type": ..., "parameters": {...}}
//	POST /admin/jobs/{uuid}/cancel
func NewHandler(m *Manager, token string) http.Handler {
	token = strings.TrimSpace(token)
	want := sha256.Sum256([]byte(token))
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Cache-Control", "no-store")
		if token == "" {
			writeError(w, http.StatusServiceUnavailable, "admin API is disabled")
			return
		}
		const prefix = "Bearer "
		h := r.Header.Get("Authorization")
		got := sha256.Sum256([]byte(strings.TrimPrefix(h, prefix)))
		if !strings.HasPrefix(h, prefix) || subtle.ConstantTimeCompare(got[:], want[:]) != 1 {
			w.Header().Set("WWW-Authenticate", `Bearer realm="admin"`)
			writeError(w, http.StatusUnauthorized, "unauthorized")
			return
		}
		ctx, cancel := context.WithTimeout(r.Context(), requestTimeout)
		defer cancel()
		r = r.WithContext(ctx)

		path := strings.TrimSuffix(r.URL.Path, "/")
		switch {
		case path == "/admin/status":
			handleStatus(m, w, r)
		case path == "/admin/jobs":
			switch r.Method {
			case http.MethodGet:
				handleList(m, w, r)
			case http.MethodPost:
				handleCreate(m, w, r)
			default:
				methodNotAllowed(w, "GET, POST")
			}
		case strings.HasPrefix(path, "/admin/jobs/") && strings.HasSuffix(path, "/cancel"):
			id := strings.TrimSuffix(strings.TrimPrefix(path, "/admin/jobs/"), "/cancel")
			handleCancel(m, w, r, id)
		default:
			writeError(w, http.StatusNotFound, "not found")
		}
	})
}

func writeJSON(w http.ResponseWriter, status int, v any) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(v)
}

func writeError(w http.ResponseWriter, status int, msg string) {
	writeJSON(w, status, map[string]string{"error": msg})
}

func methodNotAllowed(w http.ResponseWriter, allow string) {
	w.Header().Set("Allow", allow)
	writeError(w, http.StatusMethodNotAllowed, "method not allowed")
}

func handleStatus(m *Manager, w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet {
		methodNotAllowed(w, "GET")
		return
	}
	st, err := m.Status(r.Context())
	if err != nil {
		slog.Error("admin status query failed")
		writeError(w, http.StatusInternalServerError, "internal server error")
		return
	}
	writeJSON(w, http.StatusOK, st)
}

func handleList(m *Manager, w http.ResponseWriter, r *http.Request) {
	limit := 20
	if v := r.URL.Query().Get("limit"); v != "" {
		n, err := strconv.Atoi(v)
		if err != nil || n < 1 || n > 100 {
			writeError(w, http.StatusBadRequest, "limit must be between 1 and 100")
			return
		}
		limit = n
	}
	jobs, err := m.List(r.Context(), limit)
	if err != nil {
		slog.Error("admin jobs list failed")
		writeError(w, http.StatusInternalServerError, "internal server error")
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"jobs": jobs})
}

func handleCreate(m *Manager, w http.ResponseWriter, r *http.Request) {
	body, err := io.ReadAll(http.MaxBytesReader(w, r.Body, maxRequestBody))
	if err != nil {
		writeError(w, http.StatusBadRequest, "request body is too large or unreadable")
		return
	}
	var req struct {
		Type       string          `json:"type"`
		Parameters json.RawMessage `json:"parameters"`
	}
	dec := json.NewDecoder(strings.NewReader(string(body)))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&req); err != nil {
		writeError(w, http.StatusBadRequest, "body must be JSON {\"type\", \"parameters\"}")
		return
	}
	if _, err := dec.Token(); err != io.EOF {
		writeError(w, http.StatusBadRequest, "body must be a single JSON object")
		return
	}
	job, err := m.Start(r.Context(), req.Type, req.Parameters)
	var verr *ValidationError
	switch {
	case err == nil:
		writeJSON(w, http.StatusCreated, job)
	case errors.As(err, &verr):
		writeError(w, http.StatusBadRequest, verr.Msg)
	case errors.Is(err, ErrBusy):
		writeError(w, http.StatusConflict, "another job is already running")
	case errors.Is(err, ErrUnavailable):
		writeError(w, http.StatusServiceUnavailable, "this job type is not available on this server")
	default:
		writeError(w, http.StatusInternalServerError, "failed to start job")
	}
}

func handleCancel(m *Manager, w http.ResponseWriter, r *http.Request, id string) {
	if r.Method != http.MethodPost {
		methodNotAllowed(w, "POST")
		return
	}
	if !validUUID(id) {
		writeError(w, http.StatusNotFound, "job not found")
		return
	}
	job, err := m.Cancel(r.Context(), id)
	switch {
	case err == nil:
		writeJSON(w, http.StatusAccepted, job)
	case errors.Is(err, ErrNotFound):
		writeError(w, http.StatusNotFound, "job not found")
	case errors.Is(err, ErrNotRunning):
		writeError(w, http.StatusConflict, "job is not running")
	default:
		slog.Error("admin job cancel failed", "job_id", id)
		writeError(w, http.StatusInternalServerError, "internal server error")
	}
}

// validUUID accepts only canonical lowercase/uppercase hex 8-4-4-4-12.
func validUUID(s string) bool {
	if len(s) != 36 {
		return false
	}
	for i := 0; i < len(s); i++ {
		c := s[i]
		switch i {
		case 8, 13, 18, 23:
			if c != '-' {
				return false
			}
		default:
			if !(c >= '0' && c <= '9' || c >= 'a' && c <= 'f' || c >= 'A' && c <= 'F') {
				return false
			}
		}
	}
	return true
}
