package install_test

import (
	"os"
	"regexp"
	"strings"
	"testing"
)

// TestInstallerNeedsNoPython: the installer's helpers are gencore-agent subcommands (SEC-07,
// docs/security/triage-2026-12-29-image-scan.md), so GencoreOS ships no python3. The ClickHouse
// schema step is `setup clickhouse-schema`, which splits statements with pkg/chschema as
// Central's migrator does (a ';' in a trailing comment once split 013_dhcp_dns.sql mid-table and
// failed every fresh install, lab 2026-12-25).
func TestInstallerNeedsNoPython(t *testing.T) {
	src, err := os.ReadFile("install.sh")
	if err != nil {
		t.Fatal(err)
	}
	for i, line := range strings.Split(string(src), "\n") {
		// The wait for a running unattended-upgrade names its interpreter only to find it.
		if strings.Contains(line, "python") && !strings.Contains(line, "unattended-upgrade") {
			t.Errorf("install.sh:%d uses Python: %s", i+1, strings.TrimSpace(line))
		}
	}
	for _, want := range []string{`setup clickhouse-schema -url "$ch_url"`, "setup agent-config ", "setup initial-config -api "} {
		if !strings.Contains(string(src), want) {
			t.Errorf("install.sh does not run %q", want)
		}
	}
	if regexp.MustCompile(`(?m)^\s+python3\s*$`).Match(mustRead(t, "../../os/mkosi/mkosi.profiles/product/mkosi.conf")) {
		t.Error("the product image still installs python3")
	}
}

func mustRead(t *testing.T, path string) []byte {
	t.Helper()
	b, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	return b
}
