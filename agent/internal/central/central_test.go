package central

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestEnrollValidatesInput(t *testing.T) {
	ctx := context.Background()
	dir := t.TempDir()
	cases := map[string]EnrollOptions{
		"token must start": {DataDir: dir, URL: "https://c:8443", Token: "nope", CAFingerprint: "x"},
		"must be https":    {DataDir: dir, URL: "http://c:8443", Token: "gce_x", CAFingerprint: "x"},
	}
	for want, o := range cases {
		if err := Enroll(ctx, o); err == nil || !strings.Contains(err.Error(), want) {
			t.Errorf("%s: %v", want, err)
		}
	}
	if err := os.MkdirAll(Dir(dir), 0o700); err != nil {
		t.Fatal(err)
	}
	_ = os.WriteFile(filepath.Join(Dir(dir), fileState), []byte(`{}`), 0o644)
	if err := Enroll(ctx, EnrollOptions{DataDir: dir, URL: "https://c", Token: "gce_x"}); err == nil || !strings.Contains(err.Error(), "already enrolled") {
		t.Fatalf("second enrolment: %v", err)
	}
	if _, err := Open(t.TempDir(), nil); !errors.Is(err, ErrNotEnrolled) {
		t.Fatalf("open unenrolled: %v", err)
	}
}

func TestRecoverPair(t *testing.T) {
	for name, files := range map[string][]string{
		"crash before any rename":        {fileKey + ".next", fileCert + ".next"},
		"crash between the two renames":  {fileCert + ".next"},
		"no renewal in progress (no-op)": {},
	} {
		t.Run(name, func(t *testing.T) {
			data := t.TempDir()
			dir := Dir(data)
			_ = os.MkdirAll(dir, 0o700)
			_ = os.WriteFile(filepath.Join(dir, fileKey), []byte("old-or-moved-key"), 0o600)
			_ = os.WriteFile(filepath.Join(dir, fileCert), []byte("old-cert"), 0o644)
			for _, f := range files {
				_ = os.WriteFile(filepath.Join(dir, f), []byte("new"), 0o600)
			}
			if err := RecoverPair(data); err != nil {
				t.Fatal(err)
			}
			cert, _ := os.ReadFile(filepath.Join(dir, fileCert))
			if len(files) > 0 && string(cert) != "new" || len(files) == 0 && string(cert) != "old-cert" {
				t.Fatalf("cert = %q", cert)
			}
			for _, f := range []string{fileKey + ".next", fileCert + ".next"} {
				if _, err := os.Stat(filepath.Join(dir, f)); err == nil {
					t.Fatalf("%s left behind", f)
				}
			}
		})
	}
}
