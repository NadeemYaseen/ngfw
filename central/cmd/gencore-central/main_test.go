package main

import (
	"bytes"
	"strings"
	"testing"
	"time"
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

func TestIngestBufferConfig(t *testing.T) {
	t.Setenv("GENCORE_CENTRAL_INGEST_NATS_REPLICAS", "3")
	t.Setenv("GENCORE_CENTRAL_INGEST_NATS_MAX_GB", "50")
	t.Setenv("GENCORE_CENTRAL_INGEST_NATS_MAX_AGE", "24h")
	bc, err := ingestBufferConfig("nats://n:4222")
	if err != nil || bc.Replicas != 3 || bc.MaxBytes != 50<<30 || bc.MaxAge != 24*time.Hour || bc.URL != "nats://n:4222" {
		t.Fatalf("%+v %v", bc, err)
	}
	for k, v := range map[string]string{"GENCORE_CENTRAL_INGEST_NATS_REPLICAS": "0", "GENCORE_CENTRAL_INGEST_NATS_MAX_GB": "x", "GENCORE_CENTRAL_INGEST_NATS_MAX_AGE": "5m"} {
		t.Run(k, func(t *testing.T) {
			t.Setenv(k, v)
			if _, err := ingestBufferConfig("nats://n:4222"); err == nil {
				t.Fatalf("%s=%s accepted", k, v)
			}
		})
	}
}
