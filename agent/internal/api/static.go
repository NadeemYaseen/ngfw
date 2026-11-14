package api

import (
	"io/fs"
	"net/http"
	"path"
	"strings"
)

// uiCSP allows the single-page app: same-origin scripts/styles/fonts, inline style attributes
// set by the chart library, data: images, and same-origin fetch/WebSocket.
const uiCSP = "default-src 'self'; script-src 'self'; style-src 'self' 'unsafe-inline'; img-src 'self' data:; font-src 'self' data:; connect-src 'self'; frame-ancestors 'none'; base-uri 'none'; form-action 'self'"

// uiHandler serves the embedded UI with history-API fallback to index.html for client routes.
// Hashed assets are cacheable; index.html never is.
func uiHandler(ui fs.FS) http.Handler {
	files := http.FS(ui)
	server := http.FileServer(files)
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodGet && r.Method != http.MethodHead {
			http.Error(w, http.StatusText(http.StatusMethodNotAllowed), http.StatusMethodNotAllowed)
			return
		}
		h := w.Header()
		h.Set("Content-Security-Policy", uiCSP)
		p := path.Clean("/" + r.URL.Path)
		if p != "/" {
			if f, err := ui.Open(strings.TrimPrefix(p, "/")); err == nil {
				if st, err := f.Stat(); err == nil && !st.IsDir() {
					_ = f.Close()
					if strings.HasPrefix(p, "/assets/") {
						h.Set("Cache-Control", "public, max-age=31536000, immutable")
					}
					server.ServeHTTP(w, r)
					return
				}
				_ = f.Close()
			}
		}
		// Client-side route or "/": serve the app shell.
		h.Set("Cache-Control", "no-store")
		r2 := r.Clone(r.Context())
		r2.URL.Path = "/"
		server.ServeHTTP(w, r2)
	})
}

// noUIHandler answers / when the binary was built without the web UI.
func noUIHandler() http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/" {
			http.NotFound(w, r)
			return
		}
		w.Header().Set("Content-Type", "text/plain; charset=utf-8")
		_, _ = w.Write([]byte("gencore-agent: management API at /api/v1 (OpenAPI: /api/v1/openapi.json). This build has no web UI.\n"))
	})
}
