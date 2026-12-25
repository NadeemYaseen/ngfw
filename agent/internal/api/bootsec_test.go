package api

import (
	"net/http"
	"os"
	"path/filepath"
	"testing"

	"github.com/gencore/ngfw/agent/internal/bootsec"
)

func TestBootSecurityEndpoints(t *testing.T) {
	env := newEnv(t, true)
	aud := env.login("aud", audPW)
	admin := env.login("admin", adminPW)
	root := t.TempDir()
	for p, b := range map[string]string{
		bootsec.DataEnv:         "STATE=encrypted\nUNLOCK=tpm2\nCREATED=yes\nRECOVERY_KEY=new\n",
		bootsec.RecoveryKeyFile: "cbdefghi-jklnrtuv\n",
	} {
		f := filepath.Join(root, p)
		if err := os.MkdirAll(filepath.Dir(f), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(f, []byte(b), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	env.srv.opts.BootSecurity = bootsec.Reader{Root: root}
	st := decode[bootsec.Status](t, aud.expect(http.MethodGet, "/api/v1/system/boot-security", nil, 200))
	if st.Data.State != "encrypted" || !st.Data.RecoveryKeyPending {
		t.Fatalf("status %+v", st)
	}
	aud.expect(http.MethodGet, "/api/v1/system/boot-security/recovery-key", nil, 403)
	if k := decode[RecoveryKeyInfo](t, admin.expect(http.MethodGet, "/api/v1/system/boot-security/recovery-key", nil, 200)); k.Key != "cbdefghi-jklnrtuv" {
		t.Fatalf("key %+v", k)
	}
	aud.expect(http.MethodDelete, "/api/v1/system/boot-security/recovery-key", nil, 403)
	admin.expect(http.MethodDelete, "/api/v1/system/boot-security/recovery-key", nil, 204)
	if body := admin.expect(http.MethodGet, "/api/v1/system/boot-security/recovery-key", nil, 404); errCode(t, body) != "boot_security.no_recovery_key" {
		t.Fatalf("after confirm: %s", body)
	}
	if body := admin.expect(http.MethodPost, "/api/v1/system/boot-security/esp", nil, 409); errCode(t, body) != "boot_security.not_image" {
		t.Fatalf("esp on a non-image: %s", body)
	}
}
