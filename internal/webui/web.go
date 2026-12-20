package webui

import (
	"net/http"
	"os"
	"path"
	"path/filepath"
	"strings"
)

// Handler serves Vite's production assets and falls back to index.html for
// client-side routes. API handlers should be registered before this catch-all.
func Handler(dir string) http.Handler {
	if strings.TrimSpace(dir) == "" {
		dir = "/app/webui"
	}
	files := http.FileServer(http.Dir(dir))
	index := filepath.Join(dir, "index.html")

	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodGet && r.Method != http.MethodHead {
			http.Error(w, "Method not allowed", http.StatusMethodNotAllowed)
			return
		}

		name := strings.TrimPrefix(path.Clean("/"+r.URL.Path), "/")
		if name == "." {
			name = "index.html"
		}
		if info, err := os.Stat(filepath.Join(dir, filepath.FromSlash(name))); err == nil {
			if !info.IsDir() {
				files.ServeHTTP(w, r)
				return
			}
			if strings.HasSuffix(r.URL.Path, "/") {
				files.ServeHTTP(w, r)
				return
			}
		}

		if r.URL.Path == "/" || strings.Contains(r.Header.Get("Accept"), "text/html") {
			if _, err := os.Stat(index); err == nil {
				http.ServeFile(w, r, index)
				return
			}
		}
		http.NotFound(w, r)
	})
}
