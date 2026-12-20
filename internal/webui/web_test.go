package webui

import (
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestHandlerServesAssetsAndClientRoutes(t *testing.T) {
	dir := t.TempDir()
	if err := os.MkdirAll(filepath.Join(dir, "assets"), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, "index.html"), []byte("dashboard"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, "assets", "app.js"), []byte("bundle"), 0o644); err != nil {
		t.Fatal(err)
	}

	handler := Handler(dir)
	for _, tc := range []struct {
		path, accept, body string
	}{
		{path: "/", accept: "text/html", body: "dashboard"},
		{path: "/search", accept: "text/html", body: "dashboard"},
		{path: "/assets/app.js", body: "bundle"},
	} {
		r := httptest.NewRequest(http.MethodGet, tc.path, nil)
		r.Header.Set("Accept", tc.accept)
		w := httptest.NewRecorder()
		handler.ServeHTTP(w, r)
		if w.Code != http.StatusOK || !strings.Contains(w.Body.String(), tc.body) {
			t.Errorf("GET %s: status=%d body=%q, want %q", tc.path, w.Code, w.Body.String(), tc.body)
		}
	}

	missing := httptest.NewRequest(http.MethodGet, "/missing.js", nil)
	w := httptest.NewRecorder()
	handler.ServeHTTP(w, missing)
	if w.Code != http.StatusNotFound {
		t.Errorf("missing asset status=%d, want 404", w.Code)
	}

	post := httptest.NewRequest(http.MethodPost, "/", nil)
	w = httptest.NewRecorder()
	handler.ServeHTTP(w, post)
	if w.Code != http.StatusMethodNotAllowed {
		t.Errorf("POST status=%d, want 405", w.Code)
	}
}
