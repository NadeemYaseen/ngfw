// Command cvewatch reports the published CVEs that affect the engine and data-plane versions
// pinned in dataplane/VERSIONS and os/VERSIONS (SEC-07, ADR-0119). Go modules and the web
// lockfile have their own scanners (govulncheck, pnpm audit); these components are C programs
// built or packaged from upstream releases, so they are looked up by CPE in the NVD CVE API 2.0.
//
//	go run ./tools/cvewatch [-fail-on high] [-exceptions tools/cvewatch/exceptions.txt]
//
// A CVE applies when one of its vulnerable CPE matches names the product and either the pinned
// version itself or a version range that contains it. A match with no version and no range
// ("all versions") applies too: it needs a person to look at it. CVEs that NVD has not rated yet
// count as unrated and fail like high ones until they are triaged (docs/security/vulnerability-management.md).
//
// The exit status is 1 when an applicable CVE at or above -fail-on is not covered by an
// unexpired exception, 2 on a usage or lookup error. NVD_API_KEY (optional, free) raises NVD's
// rate limit.
package main

import (
	"bufio"
	"context"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"os"
	"sort"
	"strconv"
	"strings"
	"time"
)

// product is one pinned component and its CPE (vendor:product as NVD names it).
type product struct {
	Name string
	Key  string // key in a VERSIONS file
	Trim string // prefix removed from the pinned value (a tag name)
	CPE  string // cpe:2.3:a:<vendor>:<product>; empty: NVD has no CPE, monitored by hand
	Note string
}

// watched is the list of pinned components. Add a row when a VERSIONS file gains one.
var watched = []product{
	{Name: "VPP", Key: "VPP_TAG", Trim: "v", Note: "no CPE in NVD (checked 2026-12-24): follow FD.io security announcements (vpp-dev list) at each DP-10 upgrade"},
	{Name: "DPDK", Key: "DPDK_VERSION", CPE: "cpe:2.3:a:dpdk:data_plane_development_kit"},
	{Name: "nDPI", Key: "NDPI_TAG", CPE: "cpe:2.3:a:ntop:ndpi"},
	{Name: "Suricata", Key: "SURICATA_TAG", Trim: "suricata-", CPE: "cpe:2.3:a:oisf:suricata"},
	{Name: "Zeek", Key: "ZEEK_VERSION", CPE: "cpe:2.3:a:zeek:zeek"},
	{Name: "ClickHouse", Key: "CLICKHOUSE_VERSION", CPE: "cpe:2.3:a:clickhouse:clickhouse"},
}

const nvdNotice = "This product uses the NVD API but is not endorsed or certified by the NVD."

func main() {
	versions := flag.String("versions", "dataplane/VERSIONS,os/VERSIONS", "comma-separated VERSIONS files")
	exceptions := flag.String("exceptions", "tools/cvewatch/exceptions.txt", "exceptions file (CVE id, expiry date, reason)")
	failOn := flag.String("fail-on", "high", "lowest severity that fails: critical, high, medium, low")
	api := flag.String("api", "https://services.nvd.nist.gov/rest/json/cves/2.0", "NVD CVE API 2.0 endpoint")
	flag.Parse()

	threshold, ok := severityRank[strings.ToUpper(*failOn)]
	if !ok {
		fmt.Fprintf(os.Stderr, "cvewatch: unknown severity %q\n", *failOn)
		os.Exit(2)
	}
	pins, err := readVersions(strings.Split(*versions, ","))
	if err != nil {
		fmt.Fprintln(os.Stderr, "cvewatch:", err)
		os.Exit(2)
	}
	exc, err := readExceptions(*exceptions, time.Now())
	if err != nil {
		fmt.Fprintln(os.Stderr, "cvewatch:", err)
		os.Exit(2)
	}
	c := &client{api: *api, key: os.Getenv("NVD_API_KEY"), http: &http.Client{Timeout: 60 * time.Second}}
	if c.key == "" {
		c.pause = 6500 * time.Millisecond // 5 requests per 30 s without a key
	} else {
		c.pause = 700 * time.Millisecond
	}
	failed, err := run(context.Background(), os.Stdout, c, pins, exc, threshold)
	if err != nil {
		fmt.Fprintln(os.Stderr, "cvewatch:", err)
		os.Exit(2)
	}
	if failed {
		os.Exit(1)
	}
}

// run looks up every watched product and prints the report. It returns true when a finding at
// or above the threshold has no exception.
func run(ctx context.Context, w io.Writer, c *client, pins map[string]string, exc exceptionSet, threshold int) (bool, error) {
	failed := false
	for id, e := range exc.expired {
		fmt.Fprintf(w, "EXPIRED exception %s (%s): %s\n", id, e.Expiry, e.Reason)
	}
	for _, p := range watched {
		raw, ok := pins[p.Key]
		if !ok {
			return false, fmt.Errorf("%s: %s is not in the VERSIONS files", p.Name, p.Key)
		}
		version := strings.TrimPrefix(raw, p.Trim)
		if p.CPE == "" {
			fmt.Fprintf(w, "== %s %s: not machine-monitored; %s\n", p.Name, version, p.Note)
			continue
		}
		cves, err := c.fetch(ctx, p.CPE)
		if err != nil {
			return false, fmt.Errorf("%s: %w", p.Name, err)
		}
		var found []finding
		for _, cv := range cves {
			if why, ok := applies(cv, p.CPE, version); ok {
				sev, score := cv.severity()
				found = append(found, finding{ID: cv.ID, Severity: sev, Score: score, Why: why, Summary: cv.summary()})
			}
		}
		sort.Slice(found, func(i, j int) bool {
			if severityRank[found[i].Severity] != severityRank[found[j].Severity] {
				return severityRank[found[i].Severity] > severityRank[found[j].Severity]
			}
			return found[i].ID > found[j].ID
		})
		fmt.Fprintf(w, "== %s %s (%s): %d CVEs listed for the product, %d apply\n", p.Name, version, p.CPE, len(cves), len(found))
		for _, f := range found {
			mark := ""
			if e, ok := exc.active[f.ID]; ok {
				mark = " [exception until " + e.Expiry + ": " + e.Reason + "]"
			} else if severityRank[f.Severity] >= threshold {
				mark = " [FAIL]"
				failed = true
			}
			fmt.Fprintf(w, "  %s %s %.1f (%s): %s%s\n", f.ID, f.Severity, f.Score, f.Why, f.Summary, mark)
		}
	}
	fmt.Fprintln(w, nvdNotice)
	return failed, nil
}

type finding struct {
	ID, Severity, Why, Summary string
	Score                      float64
}

// severityRank orders severities; UNRATED (no NVD score yet) fails like HIGH until triaged.
var severityRank = map[string]int{"NONE": 0, "LOW": 1, "MEDIUM": 2, "HIGH": 3, "UNRATED": 3, "CRITICAL": 4}

// readVersions reads KEY=VALUE lines (comments and blanks ignored) from the files.
func readVersions(files []string) (map[string]string, error) {
	out := map[string]string{}
	for _, f := range files {
		b, err := os.ReadFile(strings.TrimSpace(f))
		if err != nil {
			return nil, err
		}
		for _, line := range strings.Split(string(b), "\n") {
			line = strings.TrimSpace(line)
			if line == "" || strings.HasPrefix(line, "#") {
				continue
			}
			if k, v, ok := strings.Cut(line, "="); ok {
				out[strings.TrimSpace(k)] = strings.Trim(strings.TrimSpace(v), `"'`)
			}
		}
	}
	return out, nil
}

type exception struct{ Expiry, Reason string }

type exceptionSet struct{ active, expired map[string]exception }

// readExceptions reads "CVE-ID YYYY-MM-DD reason" lines. An exception counts until the end of
// its expiry day; a missing file means no exceptions.
func readExceptions(path string, now time.Time) (exceptionSet, error) {
	set := exceptionSet{active: map[string]exception{}, expired: map[string]exception{}}
	f, err := os.Open(path)
	if errors.Is(err, os.ErrNotExist) {
		return set, nil
	}
	if err != nil {
		return set, err
	}
	defer func() { _ = f.Close() }()
	sc := bufio.NewScanner(f)
	n := 0
	for sc.Scan() {
		n++
		line := strings.TrimSpace(sc.Text())
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		fields := strings.Fields(line)
		if len(fields) < 3 || !strings.HasPrefix(fields[0], "CVE-") {
			return set, fmt.Errorf("%s:%d: want \"CVE-ID YYYY-MM-DD reason\"", path, n)
		}
		day, err := time.Parse("2006-01-02", fields[1])
		if err != nil {
			return set, fmt.Errorf("%s:%d: expiry: %w", path, n, err)
		}
		if day.Sub(now.UTC().Truncate(24*time.Hour)) > 366*24*time.Hour {
			return set, fmt.Errorf("%s:%d: expiry more than a year ahead", path, n)
		}
		e := exception{Expiry: fields[1], Reason: strings.Join(fields[2:], " ")}
		if now.After(day.Add(24 * time.Hour)) {
			set.expired[fields[0]] = e
		} else {
			set.active[fields[0]] = e
		}
	}
	return set, sc.Err()
}

// NVD CVE API 2.0 response, the fields used here.
type nvdPage struct {
	ResultsPerPage  int `json:"resultsPerPage"`
	StartIndex      int `json:"startIndex"`
	TotalResults    int `json:"totalResults"`
	Vulnerabilities []struct {
		CVE cve `json:"cve"`
	} `json:"vulnerabilities"`
}

type cve struct {
	ID           string `json:"id"`
	VulnStatus   string `json:"vulnStatus"`
	Descriptions []struct {
		Lang  string `json:"lang"`
		Value string `json:"value"`
	} `json:"descriptions"`
	Metrics        map[string][]metric `json:"metrics"`
	Configurations []struct {
		Nodes []struct {
			Negate   bool       `json:"negate"`
			CPEMatch []cpeMatch `json:"cpeMatch"`
		} `json:"nodes"`
	} `json:"configurations"`
}

type metric struct {
	Type     string `json:"type"`
	CVSSData struct {
		BaseScore    float64 `json:"baseScore"`
		BaseSeverity string  `json:"baseSeverity"`
	} `json:"cvssData"`
	BaseSeverity string `json:"baseSeverity"` // CVSS v2 keeps it outside cvssData
}

type cpeMatch struct {
	Vulnerable            bool   `json:"vulnerable"`
	Criteria              string `json:"criteria"`
	VersionStartIncluding string `json:"versionStartIncluding"`
	VersionStartExcluding string `json:"versionStartExcluding"`
	VersionEndIncluding   string `json:"versionEndIncluding"`
	VersionEndExcluding   string `json:"versionEndExcluding"`
}

// severity is the newest CVSS version's rating, the primary (NVD) score first.
func (c cve) severity() (string, float64) {
	for _, k := range []string{"cvssMetricV40", "cvssMetricV31", "cvssMetricV30", "cvssMetricV2"} {
		ms := c.Metrics[k]
		if len(ms) == 0 {
			continue
		}
		m := ms[0]
		for _, x := range ms {
			if x.Type == "Primary" {
				m = x
				break
			}
		}
		s := m.CVSSData.BaseSeverity
		if s == "" {
			s = m.BaseSeverity
		}
		if s != "" {
			return strings.ToUpper(s), m.CVSSData.BaseScore
		}
	}
	return "UNRATED", 0
}

func (c cve) summary() string {
	for _, d := range c.Descriptions {
		if d.Lang == "en" {
			s := strings.Join(strings.Fields(d.Value), " ")
			if len(s) > 140 {
				s = s[:137] + "..."
			}
			return s
		}
	}
	return ""
}

// applies reports whether a vulnerable CPE match of the product covers version, and how.
func applies(c cve, cpe, version string) (string, bool) {
	prefix := cpe + ":"
	for _, cfg := range c.Configurations {
		for _, n := range cfg.Nodes {
			if n.Negate {
				continue
			}
			for _, m := range n.CPEMatch {
				if !m.Vulnerable || !strings.HasPrefix(m.Criteria, prefix) {
					continue
				}
				v := strings.SplitN(strings.TrimPrefix(m.Criteria, prefix), ":", 2)[0]
				switch v {
				case "-":
					continue
				case "*":
					if why, ok := inRange(m, version); ok {
						return why, true
					}
				default:
					if compareVersions(v, version) == 0 {
						return "version " + v, true
					}
				}
			}
		}
	}
	return "", false
}

func inRange(m cpeMatch, v string) (string, bool) {
	var parts []string
	if m.VersionStartIncluding != "" {
		if compareVersions(v, m.VersionStartIncluding) < 0 {
			return "", false
		}
		parts = append(parts, ">= "+m.VersionStartIncluding)
	}
	if m.VersionStartExcluding != "" {
		if compareVersions(v, m.VersionStartExcluding) <= 0 {
			return "", false
		}
		parts = append(parts, "> "+m.VersionStartExcluding)
	}
	if m.VersionEndIncluding != "" {
		if compareVersions(v, m.VersionEndIncluding) > 0 {
			return "", false
		}
		parts = append(parts, "<= "+m.VersionEndIncluding)
	}
	if m.VersionEndExcluding != "" {
		if compareVersions(v, m.VersionEndExcluding) >= 0 {
			return "", false
		}
		parts = append(parts, "< "+m.VersionEndExcluding)
	}
	if len(parts) == 0 {
		return "all versions", true
	}
	return "range " + strings.Join(parts, ", "), true
}

// compareVersions compares dotted versions part by part, numerically where both parts are
// numbers; missing parts count as 0 (5.0 == 5.0.0).
func compareVersions(a, b string) int {
	split := func(s string) []string {
		return strings.FieldsFunc(s, func(r rune) bool { return r == '.' || r == '-' || r == '_' })
	}
	pa, pb := split(a), split(b)
	for i := 0; i < len(pa) || i < len(pb); i++ {
		x, y := "0", "0"
		if i < len(pa) {
			x = pa[i]
		}
		if i < len(pb) {
			y = pb[i]
		}
		nx, ex := strconv.Atoi(x)
		ny, ey := strconv.Atoi(y)
		switch {
		case ex == nil && ey == nil:
			if nx != ny {
				if nx < ny {
					return -1
				}
				return 1
			}
		case x != y:
			if x < y {
				return -1
			}
			return 1
		}
	}
	return 0
}

type client struct {
	api, key string
	http     *http.Client
	pause    time.Duration
	calls    int
}

// fetch returns every non-rejected CVE NVD lists for the product, all pages.
func (c *client) fetch(ctx context.Context, cpe string) ([]cve, error) {
	var out []cve
	for start := 0; ; {
		q := url.Values{}
		q.Set("virtualMatchString", cpe)
		q.Set("noRejected", "")
		q.Set("resultsPerPage", "2000")
		q.Set("startIndex", strconv.Itoa(start))
		var page nvdPage
		if err := c.get(ctx, c.api+"?"+strings.Replace(q.Encode(), "noRejected=", "noRejected", 1), &page); err != nil {
			return nil, err
		}
		for _, v := range page.Vulnerabilities {
			out = append(out, v.CVE)
		}
		start += len(page.Vulnerabilities)
		if len(page.Vulnerabilities) == 0 || start >= page.TotalResults {
			return out, nil
		}
	}
}

func (c *client) get(ctx context.Context, u string, v any) error {
	for attempt := 0; ; attempt++ {
		if c.calls > 0 {
			select {
			case <-ctx.Done():
				return ctx.Err()
			case <-time.After(c.pause):
			}
		}
		c.calls++
		req, err := http.NewRequestWithContext(ctx, http.MethodGet, u, nil)
		if err != nil {
			return err
		}
		if c.key != "" {
			req.Header.Set("apiKey", c.key)
		}
		resp, err := c.http.Do(req)
		if err != nil {
			if attempt < 2 {
				continue
			}
			return err
		}
		body, err := io.ReadAll(io.LimitReader(resp.Body, 64<<20))
		_ = resp.Body.Close()
		if err != nil {
			return err
		}
		if resp.StatusCode == http.StatusTooManyRequests || resp.StatusCode == http.StatusForbidden || resp.StatusCode >= 500 {
			if attempt < 2 {
				continue
			}
		}
		if resp.StatusCode != http.StatusOK {
			return fmt.Errorf("NVD: %s", resp.Status)
		}
		return json.Unmarshal(body, v)
	}
}
