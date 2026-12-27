package api

import (
	"net/http"
	"path/filepath"
	"testing"

	"github.com/gencore/ngfw/agent/internal/prefs"
)

func TestSavedViews(t *testing.T) {
	env := newEnv(t, true)
	st, err := prefs.Open(filepath.Join(t.TempDir(), "views.json"))
	if err != nil {
		t.Fatal(err)
	}
	env.srv.opts.Views = st
	aud := env.login("aud", audPW)
	empty := decode[SavedViews](t, aud.expect(http.MethodGet, "/api/v1/auth/views/sessions", nil, 200))
	if empty.Views == nil || len(empty.Views) != 0 {
		t.Fatalf("empty: %+v", empty)
	}
	in := SavedViews{Views: []prefs.View{{Name: "Guests denied", Params: map[string]string{"zone": "guest", "verdict": "deny"}}}}
	out := decode[SavedViews](t, aud.expect(http.MethodPut, "/api/v1/auth/views/sessions", in, 200))
	if len(out.Views) != 1 || out.Views[0].Params["zone"] != "guest" {
		t.Fatalf("put: %+v", out)
	}
	// Per administrator: another user does not see them.
	admin := env.login("admin", adminPW)
	if v := decode[SavedViews](t, admin.expect(http.MethodGet, "/api/v1/auth/views/sessions", nil, 200)); len(v.Views) != 0 {
		t.Fatalf("admin sees aud's views: %+v", v)
	}
	bad := SavedViews{Views: []prefs.View{{Name: "a", Params: map[string]string{}}, {Name: "a", Params: map[string]string{}}}}
	if body := aud.expect(http.MethodPut, "/api/v1/auth/views/sessions", bad, 422); errCode(t, body) != "views.invalid" {
		t.Fatalf("duplicate: %s", body)
	}
	if body := aud.expect(http.MethodGet, "/api/v1/auth/views/Bad_View", nil, 400); errCode(t, body) != "request.bad_path" {
		t.Fatalf("bad explorer: %s", body)
	}
	// Removing the user from the configuration drops their views.
	if err := st.Prune(map[string]bool{"admin": true}); err != nil || len(st.Get("aud", "sessions")) != 0 {
		t.Fatalf("prune: %v", err)
	}
}
