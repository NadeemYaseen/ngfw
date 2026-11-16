package api

import (
	"io/fs"
	"net/http"
	"path"
	"strings"
)

// CentralPage is the single-page app entry of the Central UI inside the web build.
const CentralPage = "central.html"

// uiCSP allows the single-page app: same-origin scripts, styles, fonts and fetches.
const uiCSP = "default-src 'self'; script-src 'self'; style-src 'self' 'unsafe-inline'; img-src 'self' data:; font-src 'self' data:; connect-src 'self'; frame-ancestors 'none'; base-uri 'none'; form-action 'self'"

// HasCentralUI reports whether ui contains the Central entry page.
func HasCentralUI(ui fs.FS) bool {
	if ui == nil {
		return false
	}
	_, err := fs.Stat(ui, CentralPage)
	return err == nil
}

// uiHandler serves the embedded web build with history-API fallback to central.html. Hashed
// assets are cacheable for a year; the entry page never is. The appliance page is not served.
func uiHandler(ui fs.FS) http.Handler {
	server := http.FileServer(http.FS(ui))
	page, _ := fs.ReadFile(ui, CentralPage)
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodGet && r.Method != http.MethodHead {
			writeError(w, errf(http.StatusMethodNotAllowed, "request.method", "%s not allowed", r.Method))
			return
		}
		h := w.Header()
		h.Set("Content-Security-Policy", uiCSP)
		p := path.Clean("/" + r.URL.Path)
		if strings.HasPrefix(p, "/assets/") || p == "/favicon.svg" {
			if st, err := fs.Stat(ui, strings.TrimPrefix(p, "/")); err == nil && !st.IsDir() {
				if strings.HasPrefix(p, "/assets/") {
					h.Set("Cache-Control", "public, max-age=31536000, immutable")
				} else {
					h.Set("Cache-Control", "public, max-age=3600")
				}
				server.ServeHTTP(w, r)
				return
			}
			writeError(w, errf(http.StatusNotFound, "request.not_found", "no such file"))
			return
		}
		h.Set("Cache-Control", "no-store")
		h.Set("Content-Type", "text/html; charset=utf-8")
		_, _ = w.Write(page)
	})
}
