// Package portal is the captive portal's web side (FW-15, ADR-0112 §4, §5): the login page,
// the "waiting for approval" page, and the answers to the operating systems' connectivity
// probes. It runs as its own unprivileged process and holds nothing: every decision is the
// agent's, asked over a local socket.
package portal

import (
	"context"
	"html/template"
	"log/slog"
	"net"
	"net/http"
	"net/netip"
	"strings"
	"time"

	"github.com/gencore/ngfw/agent/internal/access"
)

// Asker asks the agent (access.Ask on the socket; a stub in tests).
type Asker func(ctx context.Context, req access.Request) (access.Reply, error)

// Handler serves the portal.
type Handler struct {
	Ask Asker
	Log *slog.Logger
}

// probe is the answer an operating system expects from a connectivity check when it is
// online. Restricted clients get a redirect to the login page instead, which opens the
// system's captive-portal window.
type probe struct {
	status      int
	contentType string
	body        string
}

const textPlain = "text/plain; charset=utf-8"

var probes = map[string]probe{
	// Android, ChromeOS: any path, 204 (generate_204, gen_204).
	"connectivitycheck.gstatic.com": {status: http.StatusNoContent},
	"connectivitycheck.android.com": {status: http.StatusNoContent},
	"clients3.google.com":           {status: http.StatusNoContent},
	"captive.apple.com":             {200, "text/html", "<HTML><HEAD><TITLE>Success</TITLE></HEAD><BODY>Success</BODY></HTML>"},
	"www.msftconnecttest.com":       {200, textPlain, "Microsoft Connect Test"},
	"ipv6.msftconnecttest.com":      {200, textPlain, "Microsoft Connect Test"},
	"www.msftncsi.com":              {200, textPlain, "Microsoft NCSI"},
	"detectportal.firefox.com":      {200, textPlain, "success\n"},
	"nmcheck.gnome.org":             {200, textPlain, "NetworkManager is online\n"},
	"network-test.debian.org":       {200, textPlain, "NetworkManager is online\n"},
	"networkcheck.kde.org":          {200, textPlain, "OK\n"},
}

// firefoxCanonical is Firefox's other probe page.
const firefoxCanonical = `<meta http-equiv="refresh" content="0;url=https://support.mozilla.org/kb/captive-portal"/>`

// host returns the request's host name, lower case, without a port.
func host(r *http.Request) string {
	h := strings.ToLower(r.Host)
	if hh, _, err := net.SplitHostPort(h); err == nil {
		h = hh
	}
	return strings.TrimSuffix(strings.Trim(h, "[]"), ".")
}

// portalBase is the portal's own address as the client reached it: the URL its pages use.
func portalBase(r *http.Request) string {
	if a, ok := r.Context().Value(http.LocalAddrContextKey).(net.Addr); ok {
		if ap, err := netip.ParseAddrPort(a.String()); err == nil {
			ip := ap.Addr().Unmap()
			if ip.Is6() {
				return "http://[" + ip.String() + "]"
			}
			return "http://" + ip.String()
		}
	}
	return "http://" + r.Host
}

func clientAddr(r *http.Request) string {
	ap, err := netip.ParseAddrPort(r.RemoteAddr)
	if err != nil {
		return ""
	}
	return ap.Addr().Unmap().String()
}

func (h *Handler) ask(r *http.Request, req access.Request) (access.Reply, error) {
	ctx, cancel := context.WithTimeout(r.Context(), 15*time.Second)
	defer cancel()
	req.Client = clientAddr(r)
	return h.Ask(ctx, req)
}

// ServeHTTP routes: probes by host name, the portal's pages on its own address, and a
// redirect to the portal for anything else.
func (h *Handler) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	hd := w.Header()
	hd.Set("Cache-Control", "no-store")
	hd.Set("X-Content-Type-Options", "nosniff")
	hd.Set("Referrer-Policy", "no-referrer")
	hd.Set("X-Frame-Options", "DENY")
	base := portalBase(r)
	name := host(r)
	if p, ok := probes[name]; ok {
		st, err := h.ask(r, access.Request{Op: "status"})
		if err != nil || st.State == access.StateRestricted {
			http.Redirect(w, r, base+"/", http.StatusFound)
			return
		}
		if name == "detectportal.firefox.com" && strings.HasPrefix(r.URL.Path, "/canonical") {
			p = probe{200, "text/html", firefoxCanonical}
		}
		if p.contentType != "" {
			hd.Set("Content-Type", p.contentType)
		}
		w.WriteHeader(p.status)
		_, _ = w.Write([]byte(p.body))
		return
	}
	if "http://"+r.Host != base && "http://"+name != base {
		// Another site: the portal is the answer while the client is restricted.
		http.Redirect(w, r, base+"/", http.StatusFound)
		return
	}
	switch {
	case r.URL.Path == "/" && (r.Method == http.MethodGet || r.Method == http.MethodHead):
		st, err := h.ask(r, access.Request{Op: "status"})
		h.page(w, st, err, "")
	case (r.URL.Path == "/login" || r.URL.Path == "/logout") && r.Method == http.MethodPost:
		// A cross-site form (another tab of an authorized client) must not log it in or out.
		if o := r.Header.Get("Origin"); o != "" && o != base && o != "null" {
			http.Error(w, "cross-site request refused", http.StatusForbidden)
			return
		}
		r.Body = http.MaxBytesReader(w, r.Body, 4<<10)
		if err := r.ParseForm(); err != nil {
			http.Error(w, "bad request", http.StatusBadRequest)
			return
		}
		req := access.Request{Op: "logout"}
		if r.URL.Path == "/login" {
			req = access.Request{Op: "login", User: r.PostForm.Get("user"), Password: r.PostForm.Get("password"), Accept: r.PostForm.Get("accept") == "on"}
		}
		st, err := h.ask(r, req)
		h.page(w, st, err, req.Op)
	default:
		http.Redirect(w, r, base+"/", http.StatusFound)
	}
}

var errorText = map[string]string{
	"credentials":  "Wrong user name or password.",
	"rate_limited": "Too many failed attempts. Wait a minute and try again.",
	"terms":        "Accept the terms of use to continue.",
	"unavailable":  "The sign-in service is not available right now. Try again shortly.",
	"bad_request":  "That did not work. Reload the page and try again.",
}

type pageData struct {
	R access.Reply
	// Error is the message to show; Waiting: approval mode, not approved yet.
	Error, Done string
	Waiting     bool
	Off         bool
}

func (h *Handler) page(w http.ResponseWriter, st access.Reply, err error, op string) {
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	w.Header().Set("Content-Security-Policy", "default-src 'none'; style-src 'unsafe-inline'; form-action 'self'; frame-ancestors 'none'; base-uri 'none'")
	d := pageData{R: st}
	switch {
	case err != nil:
		if h.Log != nil {
			h.Log.Warn("asking the agent failed", "err", err)
		}
		d.R = access.Reply{Title: "Network access"}
		d.Error = errorText["unavailable"]
		w.WriteHeader(http.StatusServiceUnavailable)
	case st.Error != "":
		d.Error = errorText[st.Error]
		if d.Error == "" {
			d.Error = errorText["bad_request"]
		}
	}
	if d.R.Title == "" {
		d.R.Title = "Network access"
	}
	d.Off = err == nil && st.State == access.StateOff
	d.Waiting = st.State == access.StateRestricted && !st.Login
	if st.Error == "" && err == nil {
		switch {
		case op == "login" && st.State == access.StateAuthorized:
			d.Done = "You are signed in. You can close this page."
		case op == "logout":
			d.Done = "You are signed out."
		}
	}
	if err := pageTmpl.Execute(w, d); err != nil && h.Log != nil {
		h.Log.Debug("writing the page failed", "err", err)
	}
}

var pageTmpl = template.Must(template.New("page").Parse(`<!DOCTYPE html>
<html lang="en"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1">
{{if .Waiting}}<meta http-equiv="refresh" content="5">{{end}}
<title>{{.R.Title}}</title>
<style>
body{font-family:system-ui,-apple-system,"Segoe UI",Roboto,sans-serif;background:#f4f6f8;color:#1b2430;margin:0;padding:24px}
main{max-width:420px;margin:6vh auto;background:#fff;border-radius:10px;box-shadow:0 1px 4px rgba(0,0,0,.12);padding:28px}
h1{font-size:1.35rem;margin:0 0 12px}p{line-height:1.45}
label{display:block;margin:14px 0 4px;font-weight:600;font-size:.9rem}
input[type=text],input[type=password]{width:100%;box-sizing:border-box;padding:10px;border:1px solid #c4ccd6;border-radius:6px;font-size:1rem}
button{margin-top:18px;width:100%;padding:11px;border:0;border-radius:6px;background:#1f6feb;color:#fff;font-size:1rem;cursor:pointer}
.err{background:#fdecea;color:#8a1c12;padding:10px;border-radius:6px}.ok{background:#e7f6ec;color:#11602e;padding:10px;border-radius:6px}
.terms{max-height:160px;overflow:auto;border:1px solid #e1e6ec;padding:10px;border-radius:6px;white-space:pre-wrap;font-size:.85rem}
.mac{font-family:ui-monospace,monospace;font-size:1.1rem;letter-spacing:.04em}.muted{color:#5c6b7a;font-size:.85rem}
</style></head><body><main>
<h1>{{.R.Title}}</h1>
{{if .R.Message}}<p style="white-space:pre-wrap">{{.R.Message}}</p>{{end}}
{{if .Error}}<p class="err" role="alert">{{.Error}}</p>{{end}}
{{if .Done}}<p class="ok" role="status">{{.Done}}</p>{{end}}
{{if .Off}}<p>This network does not need a sign-in.</p>
{{else if eq .R.State "authorized"}}
  {{if .R.User}}<p>Signed in as <strong>{{.R.User}}</strong>{{if not .R.Expires.IsZero}} until {{.R.Expires.Local.Format "Jan 2, 15:04"}}{{end}}.</p>
  <form method="post" action="/logout"><button type="submit">Sign out</button></form>
  {{else}}<p>This device is approved. You are connected.</p>{{end}}
{{else if .Waiting}}
  <p>This device is waiting for an administrator to approve it. Give them this device address:</p>
  <p class="mac">{{if .R.MAC}}{{.R.MAC}}{{else}}(unknown){{end}}</p>
  <p class="muted">This page refreshes by itself.</p>
{{else}}
  <form method="post" action="/login" autocomplete="on">
  <label for="user">User name</label><input id="user" name="user" type="text" autocomplete="username" autocapitalize="none" required maxlength="64">
  <label for="password">Password</label><input id="password" name="password" type="password" autocomplete="current-password" required maxlength="128">
  {{if .R.Terms}}<label>Terms of use</label><div class="terms">{{.R.Terms}}</div>
  <label><input type="checkbox" name="accept" required> I accept the terms of use</label>{{end}}
  <button type="submit">Sign in</button></form>
  {{if eq .R.Mode "approval_or_portal"}}<p class="muted">No account? An administrator can approve this device: {{if .R.MAC}}<span class="mac">{{.R.MAC}}</span>{{end}}</p>{{end}}
  <p class="muted">This page is not encrypted. Do not reuse an important password here.</p>
{{end}}
</main></body></html>
`))

// Server serves h on every listen address until ctx ends. Addresses are bound with
// IP_FREEBIND, so the portal starts before VPP has put them on the interfaces.
func Server(ctx context.Context, h http.Handler, listen []string, log *slog.Logger) error {
	srv := &http.Server{
		Handler:           h,
		ReadHeaderTimeout: 5 * time.Second,
		ReadTimeout:       10 * time.Second,
		WriteTimeout:      20 * time.Second,
		IdleTimeout:       30 * time.Second,
		MaxHeaderBytes:    8 << 10,
		ErrorLog:          slog.NewLogLogger(log.Handler(), slog.LevelDebug),
	}
	errc := make(chan error, len(listen))
	for _, a := range listen {
		l, err := listenFreebind(ctx, a)
		if err != nil {
			return err
		}
		go func() { errc <- srv.Serve(limitPerAddress(l, 64)) }()
	}
	select {
	case <-ctx.Done():
		sctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		return srv.Shutdown(sctx)
	case err := <-errc:
		return err
	}
}
