package portal

import (
	"context"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"sync"
	"testing"

	"github.com/gencore/ngfw/agent/internal/access"
)

// fakeAgent: restricted until alice logs in with "pw".
type fakeAgent struct {
	mu     sync.Mutex
	authed bool
	mode   string
	reqs   []access.Request
}

func (f *fakeAgent) ask(_ context.Context, req access.Request) (access.Reply, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.reqs = append(f.reqs, req)
	r := access.Reply{State: access.StateRestricted, Mode: f.mode, MAC: "02:00:00:00:00:01", Title: "Guest <Wi-Fi>", Login: f.mode != "approval"}
	switch req.Op {
	case "login":
		if req.User == "alice" && req.Password == "pw" {
			f.authed = true
		} else {
			r.Error = "credentials"
		}
	case "logout":
		f.authed = false
	}
	if f.authed {
		r.State, r.User = access.StateAuthorized, "alice"
	}
	return r, nil
}

// serve runs h on a real listener so the local address (the portal's URL) is known.
func serve(t *testing.T, h http.Handler) string {
	t.Helper()
	srv := httptest.NewServer(h)
	t.Cleanup(srv.Close)
	return srv.URL
}

func do(t *testing.T, base, method, host, path string, form url.Values, hdr map[string]string) (*http.Response, string) {
	t.Helper()
	var body io.Reader
	if form != nil {
		body = strings.NewReader(form.Encode())
	}
	req, _ := http.NewRequest(method, base+path, body)
	if host != "" {
		req.Host = host
	}
	if form != nil {
		req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	}
	for k, v := range hdr {
		req.Header.Set(k, v)
	}
	c := &http.Client{CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
	res, err := c.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	defer res.Body.Close()
	b, _ := io.ReadAll(res.Body)
	return res, string(b)
}

func TestPortal(t *testing.T) {
	f := &fakeAgent{mode: "approval_or_portal"}
	base := serve(t, &Handler{Ask: f.ask})
	self := strings.TrimPrefix(base, "http://")
	selfHost, _, _ := net.SplitHostPort(self)

	// A restricted client's probe is sent to the portal, which opens the OS's window.
	res, _ := do(t, base, "GET", "connectivitycheck.gstatic.com", "/generate_204", nil, nil)
	if res.StatusCode != http.StatusFound || res.Header.Get("Location") != "http://"+selfHost+"/" {
		t.Fatalf("restricted probe: %d %s", res.StatusCode, res.Header.Get("Location"))
	}
	// Any other site too.
	if res, _ = do(t, base, "GET", "example.com", "/x", nil, nil); res.StatusCode != http.StatusFound {
		t.Fatalf("other site: %d", res.StatusCode)
	}
	// The login page, with the title escaped and a strict CSP.
	res, body := do(t, base, "GET", self, "/", nil, nil)
	if res.StatusCode != 200 || !strings.Contains(body, "Guest &lt;Wi-Fi&gt;") || !strings.Contains(body, `action="/login"`) ||
		!strings.Contains(res.Header.Get("Content-Security-Policy"), "default-src 'none'") || !strings.Contains(body, "02:00:00:00:00:01") {
		t.Fatalf("page %d %s", res.StatusCode, body)
	}
	// A wrong password, then the right one.
	if _, body = do(t, base, "POST", self, "/login", url.Values{"user": {"alice"}, "password": {"x"}}, nil); !strings.Contains(body, "Wrong user name or password") {
		t.Fatalf("wrong password page: %s", body)
	}
	// A cross-site form is refused before the agent is asked.
	n := len(f.reqs)
	if res, _ = do(t, base, "POST", self, "/login", url.Values{"user": {"alice"}, "password": {"pw"}}, map[string]string{"Origin": "http://evil.example"}); res.StatusCode != http.StatusForbidden || len(f.reqs) != n {
		t.Fatalf("cross-site: %d", res.StatusCode)
	}
	if _, body = do(t, base, "POST", self, "/login", url.Values{"user": {"alice"}, "password": {"pw"}}, map[string]string{"Origin": "http://" + selfHost}); !strings.Contains(body, "You are signed in") || !strings.Contains(body, "Signed in as <strong>alice</strong>") {
		t.Fatalf("login page: %s", body)
	}
	if f.reqs[len(f.reqs)-1].Client != "127.0.0.1" {
		t.Fatalf("client address: %+v", f.reqs[len(f.reqs)-1])
	}
	// Authorized: probes get the expected answers, so the OS reports it online.
	if res, _ = do(t, base, "GET", "connectivitycheck.gstatic.com", "/generate_204", nil, nil); res.StatusCode != http.StatusNoContent {
		t.Fatalf("android probe: %d", res.StatusCode)
	}
	if _, body = do(t, base, "GET", "captive.apple.com", "/hotspot-detect.html", nil, nil); !strings.Contains(body, "<TITLE>Success</TITLE>") {
		t.Fatalf("apple probe: %s", body)
	}
	if _, body = do(t, base, "GET", "www.msftconnecttest.com", "/connecttest.txt", nil, nil); body != "Microsoft Connect Test" {
		t.Fatalf("windows probe: %q", body)
	}
	if _, body = do(t, base, "POST", self, "/logout", url.Values{}, nil); !strings.Contains(body, "You are signed out") {
		t.Fatalf("logout: %s", body)
	}
	// Approval mode: the waiting page refreshes itself and shows the MAC.
	f.mode = "approval"
	if _, body = do(t, base, "GET", self, "/", nil, nil); !strings.Contains(body, "waiting for an administrator") || !strings.Contains(body, `http-equiv="refresh"`) || strings.Contains(body, `action="/login"`) {
		t.Fatalf("waiting page: %s", body)
	}
}

func FuzzPortalForm(f *testing.F) {
	agent := &fakeAgent{mode: "approval_or_portal"}
	h := &Handler{Ask: agent.ask}
	f.Add("user=alice&password=pw&accept=on", "10.0.2.1", "/login")
	f.Add("%zz", "[::1]:80", "/logout")
	f.Fuzz(func(t *testing.T, body, host, path string) {
		if !strings.HasPrefix(path, "/") {
			path = "/" + path
		}
		req, err := http.NewRequest("POST", "http://portal"+path, strings.NewReader(body))
		if err != nil {
			return
		}
		req.Host = host
		req.RemoteAddr = "10.0.2.50:40000"
		req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
		w := httptest.NewRecorder()
		h.ServeHTTP(w, req)
		if w.Code >= 500 && w.Code != http.StatusServiceUnavailable {
			t.Fatalf("status %d", w.Code)
		}
	})
}
