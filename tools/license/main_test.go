package main

import (
	"bytes"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/gencore/ngfw/pkg/license"
)

func fixed() time.Time { return time.Date(2027, 3, 1, 12, 0, 0, 0, time.UTC) }

func runOK(t *testing.T, args ...string) string {
	t.Helper()
	var out, errb bytes.Buffer
	if code := run(args, &out, &errb, fixed); code != 0 {
		t.Fatalf("%v: exit %d: %s", args, code, errb.String())
	}
	return out.String()
}

func TestKeygenIssueVerify(t *testing.T) {
	dir := t.TempDir()
	prefix := filepath.Join(dir, "k")
	runOK(t, "keygen", "-out", prefix)
	if fi, err := os.Stat(prefix + ".key"); err != nil || fi.Mode().Perm() != 0o600 {
		t.Fatalf("private key file: %v %v", fi, err)
	}
	// Never overwrites a key.
	var errb bytes.Buffer
	if code := run([]string{"keygen", "-out", prefix}, &bytes.Buffer{}, &errb, fixed); code != 1 {
		t.Fatalf("overwrite: %d", code)
	}

	lic := filepath.Join(dir, "a.lic")
	runOK(t, "issue", "-key", prefix+".key", "-id", "GC-2027-0001", "-customer", "Example Ltd", "-tier", "virtual",
		"-days", "365", "-device-id", "6f1c2a3e-1b2c-4d5e-8f90-123456789abc", "-o", lic)
	out := runOK(t, "verify", "-keys", prefix+".pub", lic)
	if !strings.Contains(out, "OK: licence GC-2027-0001 for Example Ltd, appliance virtual") || !strings.Contains(out, "state valid") ||
		!strings.Contains(out, "2027-03-01 to 2028-02-29") {
		t.Fatalf("verify: %s", out)
	}

	pub, _ := os.ReadFile(prefix + ".pub")
	ring, err := license.ParsePublicKeys(pub, false)
	if err != nil {
		t.Fatal(err)
	}
	data, _ := os.ReadFile(lic)
	l, err := ring.Verify(data)
	if err != nil || len(l.Features) != len(license.Features) || !l.BoundTo("6f1c2a3e-1b2c-4d5e-8f90-123456789abc") || l.BoundTo("6f1c2a3e-1b2c-4d5e-8f90-123456789abd") || l.GraceDays != 30 {
		t.Fatalf("issued: %+v %v", l, err)
	}

	// Fleet, chosen features, explicit dates; to stdout.
	fleet := runOK(t, "issue", "-key", prefix+".key", "-id", "GC-2027-0002", "-customer", "Example Ltd", "-kind", "fleet", "-appliances", "25",
		"-features", "central,support", "-start", "2027-01-01", "-expires", "2027-12-31", "-grace", "15", "-dev")
	l, err = ring.Verify([]byte(fleet))
	if err != nil || l.Kind != "fleet" || l.Appliances != 25 || !l.Dev || len(l.Features) != 2 || l.GraceDays != 15 {
		t.Fatalf("fleet: %+v %v", l, err)
	}
	if s := runOK(t, "show", lic); !strings.Contains(s, "NOT VERIFIED") || !strings.Contains(s, "GC-2027-0001") {
		t.Fatalf("show: %s", s)
	}

	// Refusals: appliance with two seats, unknown feature, wrong key on verify.
	for _, bad := range [][]string{
		{"issue", "-key", prefix + ".key", "-id", "X", "-customer", "C", "-appliances", "2"},
		{"issue", "-key", prefix + ".key", "-id", "X", "-customer", "C", "-features", "teleport"},
		{"issue", "-id", "X"},
	} {
		if code := run(bad, &bytes.Buffer{}, &bytes.Buffer{}, fixed); code != 1 {
			t.Errorf("%v: exit %d", bad, code)
		}
	}
	runOK(t, "keygen", "-out", filepath.Join(dir, "other"))
	errb.Reset()
	if code := run([]string{"verify", "-keys", filepath.Join(dir, "other.pub"), lic}, &bytes.Buffer{}, &errb, fixed); code != 1 || !strings.Contains(errb.String(), "does not trust") {
		t.Fatalf("wrong key: %d %s", code, errb.String())
	}
}
