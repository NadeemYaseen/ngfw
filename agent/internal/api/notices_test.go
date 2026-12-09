package api

import (
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// TestNotices: the installed release's third-party notices, as text, for logged-in users only.
func TestNotices(t *testing.T) {
	env := newEnv(t, true)
	env.srv.opts.NoticesFile = filepath.Join(t.TempDir(), "THIRD-PARTY-NOTICES.txt")
	admin := env.login("admin", adminPW)
	if body := admin.expect(http.MethodGet, "/api/v1/system/notices", nil, 404); errCode(t, body) != "system.no_notices" {
		t.Fatalf("missing file: %s", body)
	}
	if err := os.WriteFile(env.srv.opts.NoticesFile, []byte("Gencore NGFW: third-party software notices\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	if body := admin.expect(http.MethodGet, "/api/v1/system/notices", nil, 200); !strings.HasPrefix(string(body), "Gencore NGFW: third-party") {
		t.Fatalf("notices: %q", body)
	}
	env.anon().expect(http.MethodGet, "/api/v1/system/notices", nil, 401)
}
