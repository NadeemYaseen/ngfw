package main

import (
	"errors"
	"strings"
	"testing"
)

type memSecrets map[string]string

func (m memSecrets) Get(id string) (string, error) {
	if v, ok := m[id]; ok {
		return v, nil
	}
	return "", errors.New("not found")
}

func (m memSecrets) Set(id, v string) error { m[id] = v; return nil }

// TestTLSInspectionCAName: the CA the appliance makes names it once (found on the lab
// appliance, 2026-12-31: "... TLS inspection CA TLS inspection CA").
func TestTLSInspectionCAName(t *testing.T) {
	cert, _, err := tlsInspectionCA(memSecrets{})
	if err != nil {
		t.Fatal(err)
	}
	info, err := caInfo(cert)
	if err != nil {
		t.Fatal(err)
	}
	if strings.Count(info.Subject, "TLS inspection CA") != 1 || !strings.Contains(info.Subject, "Gencore NGFW") {
		t.Fatalf("subject %q", info.Subject)
	}
}
