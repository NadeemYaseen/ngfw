package main

import (
	"bytes"
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func TestCompareVersions(t *testing.T) {
	for _, c := range []struct {
		a, b string
		want int
	}{
		{"5.0", "5.0.0", 0}, {"8.0.8", "8.0.10", -1}, {"25.11", "25.7", 1}, {"26.10", "26.10", 0},
		{"25.8.33.6", "25.8.4", 1}, {"1.0-rc1", "1.0-rc2", -1},
	} {
		if got := compareVersions(c.a, c.b); got != c.want {
			t.Errorf("compareVersions(%q, %q) = %d, want %d", c.a, c.b, got, c.want)
		}
	}
}

func match(criteria string, kv ...string) cpeMatch {
	m := cpeMatch{Vulnerable: true, Criteria: criteria}
	for i := 0; i+1 < len(kv); i += 2 {
		switch kv[i] {
		case "si":
			m.VersionStartIncluding = kv[i+1]
		case "se":
			m.VersionStartExcluding = kv[i+1]
		case "ei":
			m.VersionEndIncluding = kv[i+1]
		case "ee":
			m.VersionEndExcluding = kv[i+1]
		}
	}
	return m
}

func mkCVE(id, sev string, ms ...cpeMatch) cve {
	var c cve
	c.ID = id
	if sev != "" {
		c.Metrics = map[string][]metric{"cvssMetricV31": {{Type: "Primary"}}}
		c.Metrics["cvssMetricV31"][0].CVSSData.BaseSeverity = sev
		c.Metrics["cvssMetricV31"][0].CVSSData.BaseScore = 7.5
	}
	c.Configurations = make([]struct {
		Nodes []struct {
			Negate   bool       `json:"negate"`
			CPEMatch []cpeMatch `json:"cpeMatch"`
		} `json:"nodes"`
	}, 1)
	c.Configurations[0].Nodes = make([]struct {
		Negate   bool       `json:"negate"`
		CPEMatch []cpeMatch `json:"cpeMatch"`
	}, 1)
	c.Configurations[0].Nodes[0].CPEMatch = ms
	return c
}

const sur = "cpe:2.3:a:oisf:suricata"

func TestApplies(t *testing.T) {
	for _, c := range []struct {
		name string
		m    cpeMatch
		want bool
	}{
		{"exact other version", match(sur + ":8.0.0:*:*:*:*:*:*:*"), false},
		{"exact pinned version", match(sur + ":8.0.8:*:*:*:*:*:*:*"), true},
		{"range below", match(sur+":*:*:*:*:*:*:*:*", "ee", "7.0.12"), false},
		{"range containing", match(sur+":*:*:*:*:*:*:*:*", "si", "8.0.0", "ee", "8.0.9"), true},
		{"end including equal", match(sur+":*:*:*:*:*:*:*:*", "ei", "8.0.8"), true},
		{"start excluding equal", match(sur+":*:*:*:*:*:*:*:*", "se", "8.0.8"), false},
		{"all versions", match(sur + ":*:*:*:*:*:*:*:*"), true},
		{"not applicable", match(sur + ":-:*:*:*:*:*:*:*"), false},
		{"other product", match("cpe:2.3:a:oisf:suricata_update:8.0.8:*:*:*:*:*:*:*"), false},
		{"not vulnerable", cpeMatch{Criteria: sur + ":8.0.8:*:*:*:*:*:*:*"}, false},
	} {
		if _, got := applies(mkCVE("CVE-1", "HIGH", c.m), sur, "8.0.8"); got != c.want {
			t.Errorf("%s: applies = %v, want %v", c.name, got, c.want)
		}
	}
}

func TestReadExceptions(t *testing.T) {
	dir := t.TempDir()
	p := filepath.Join(dir, "exc.txt")
	now := time.Date(2026, 12, 24, 12, 0, 0, 0, time.UTC)
	if err := os.WriteFile(p, []byte("# comment\nCVE-2026-1 2026-12-24 not reachable: ticket 1\nCVE-2026-2 2026-12-01 old\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	set, err := readExceptions(p, now)
	if err != nil {
		t.Fatal(err)
	}
	if _, ok := set.active["CVE-2026-1"]; !ok {
		t.Error("CVE-2026-1 should be active on its expiry day")
	}
	if _, ok := set.expired["CVE-2026-2"]; !ok {
		t.Error("CVE-2026-2 should be expired")
	}
	for _, bad := range []string{"CVE-1 2026-13-01 x\n", "CVE-1 2026-12-30\n", "GHSA-1 2026-12-30 x\n", "CVE-1 2028-12-30 too far\n"} {
		if err := os.WriteFile(p, []byte(bad), 0o600); err != nil {
			t.Fatal(err)
		}
		if _, err := readExceptions(p, now); err == nil {
			t.Errorf("%q: want an error", bad)
		}
	}
	if set, err := readExceptions(filepath.Join(dir, "none"), now); err != nil || len(set.active) != 0 {
		t.Errorf("missing file: %v %v", set, err)
	}
}

func TestRun(t *testing.T) {
	cves := map[string][]cve{
		sur: {
			mkCVE("CVE-2026-10", "HIGH", match(sur+":*:*:*:*:*:*:*:*", "ee", "8.0.9")),
			mkCVE("CVE-2026-11", "CRITICAL", match(sur+":*:*:*:*:*:*:*:*", "ee", "8.0.8")),
			mkCVE("CVE-2026-12", "", match(sur+":8.0.8:*:*:*:*:*:*:*")),
			mkCVE("CVE-2026-13", "MEDIUM", match(sur+":8.0.8:*:*:*:*:*:*:*")),
		},
	}
	var pages int
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		cpe := r.URL.Query().Get("virtualMatchString")
		if _, ok := r.URL.Query()["noRejected"]; !ok {
			t.Error("noRejected missing")
		}
		list := cves[cpe]
		// Two results a page, to exercise paging.
		start := 0
		if s := r.URL.Query().Get("startIndex"); s != "" {
			start = int(s[0] - '0')
		}
		end := min(start+2, len(list))
		var page nvdPage
		page.TotalResults = len(list)
		page.StartIndex = start
		for _, c := range list[min(start, end):end] {
			page.Vulnerabilities = append(page.Vulnerabilities, struct {
				CVE cve `json:"cve"`
			}{c})
		}
		pages++
		_ = json.NewEncoder(w).Encode(page)
	}))
	defer srv.Close()
	c := &client{api: srv.URL, http: srv.Client()}
	pins := map[string]string{"VPP_TAG": "v26.10", "DPDK_VERSION": "25.11", "NDPI_TAG": "5.0", "SURICATA_TAG": "suricata-8.0.8", "CLICKHOUSE_VERSION": "25.8.33.6", "ZEEK_VERSION": "9.0.2"}
	exc := exceptionSet{active: map[string]exception{}, expired: map[string]exception{}}
	var out bytes.Buffer
	failed, err := run(context.Background(), &out, c, pins, exc, severityRank["HIGH"])
	if err != nil {
		t.Fatal(err)
	}
	s := out.String()
	if !failed {
		t.Errorf("want a failure:\n%s", s)
	}
	for _, want := range []string{"VPP 26.10: not machine-monitored", "Suricata 8.0.8", "4 CVEs listed for the product, 3 apply", "CVE-2026-10 HIGH", "CVE-2026-12 UNRATED", "CVE-2026-13 MEDIUM", nvdNotice} {
		if !strings.Contains(s, want) {
			t.Errorf("report lacks %q:\n%s", want, s)
		}
	}
	if strings.Contains(s, "CVE-2026-11") {
		t.Errorf("CVE-2026-11 is fixed in 8.0.8:\n%s", s)
	}
	if strings.Contains(s, "CVE-2026-13 MEDIUM 7.5 (version 8.0.8): [FAIL]") {
		t.Error("a medium finding must not fail at -fail-on high")
	}

	// Exceptions for both failing findings: no failure.
	exc.active["CVE-2026-10"] = exception{Expiry: "2027-01-31", Reason: "not reachable"}
	exc.active["CVE-2026-12"] = exception{Expiry: "2027-01-31", Reason: "triaged: low"}
	out.Reset()
	if failed, err := run(context.Background(), &out, c, pins, exc, severityRank["HIGH"]); err != nil || failed {
		t.Errorf("with exceptions: failed=%v err=%v\n%s", failed, err, out.String())
	}

	delete(pins, "NDPI_TAG")
	if _, err := run(context.Background(), &out, c, pins, exc, severityRank["HIGH"]); err == nil {
		t.Error("a missing pin must be an error")
	}
}

func TestReadVersions(t *testing.T) {
	p := filepath.Join(t.TempDir(), "VERSIONS")
	if err := os.WriteFile(p, []byte("# c\nA=1\n B = \"2\" \n\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	m, err := readVersions([]string{p})
	if err != nil || m["A"] != "1" || m["B"] != "2" {
		t.Errorf("%v %v", m, err)
	}
}
