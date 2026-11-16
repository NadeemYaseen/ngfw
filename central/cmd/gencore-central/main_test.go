package main

import (
	"bytes"
	"strings"
	"testing"
)

func TestCommands(t *testing.T) {
	var out, errb bytes.Buffer
	if code := run([]string{"openapi"}, nil, &out, &errb); code != 0 || !strings.Contains(out.String(), `"Gencore Central API"`) {
		t.Fatalf("openapi: %d %s", code, errb.String())
	}
	t.Setenv("GENCORE_CENTRAL_DB_URL", "")
	t.Setenv("GENCORE_CENTRAL_DB_URL_FILE", "")
	if code := run([]string{"migrate"}, nil, &out, &errb); code != 1 || !strings.Contains(errb.String(), "GENCORE_CENTRAL_DB_URL") {
		t.Fatalf("migrate without db: %d %s", code, errb.String())
	}
	errb.Reset()
	if code := run([]string{"create-user", "--name", "admin"}, strings.NewReader("short\n"), &out, &errb); code != 2 || !strings.Contains(errb.String(), "at least") {
		t.Fatalf("weak password: %d %s", code, errb.String())
	}
	if code := run([]string{"create-user", "--name", "admin"}, strings.NewReader(""), &out, &errb); code != 2 {
		t.Fatalf("no password: %d", code)
	}
	if code := run([]string{"bogus"}, nil, &out, &errb); code != 2 {
		t.Fatalf("bogus: %d", code)
	}
}
