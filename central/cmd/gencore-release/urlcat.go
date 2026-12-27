package main

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"time"

	"github.com/gencore/ngfw/pkg/appconfig"
	"github.com/gencore/ngfw/pkg/tufrepo"
	"github.com/gencore/ngfw/pkg/urlcat"
)

// URL category lists for appliances without Internet access (DPI-09, ADR-0089 §5): the UT1
// archives, signed as feeds/urlcat/<category>.tar.gz into the feeds delegation.

// URLCategoryTarget is the target path of a category's archive.
func URLCategoryTarget(cat string) string { return "feeds/urlcat/" + cat + ".tar.gz" }

var urlCatNameRe = regexp.MustCompile(`^[a-z0-9_-]{1,64}$`)

// catFlag collects --category values.
type catFlag []string

func (c *catFlag) String() string { return strings.Join(*c, ",") }

func (c *catFlag) Set(v string) error {
	for _, n := range strings.Split(v, ",") {
		if !urlCatNameRe.MatchString(n) {
			return fmt.Errorf("--category %q: a UT1 list name (lower-case letters, digits, '_', '-')", n)
		}
		*c = append(*c, n)
	}
	return nil
}

// refreshURLCategories fetches each category's archive from source, checks it with the
// appliances' reader, and signs it when it changed. A failing category keeps its last signed
// archive and fails the run after the others, as refreshFeeds does.
func refreshURLCategories(ctx context.Context, repoDir, source string, cats []string, client *http.Client, now time.Time, resignBefore time.Duration, stdout io.Writer) error {
	if len(cats) == 0 {
		return errors.New("name at least one --category")
	}
	if source == "" {
		source = appconfig.DefaultURLCategorySource
	}
	if !strings.HasPrefix(source, "https://") || !strings.HasSuffix(source, "/") {
		return errors.New("--source must be an https:// URL ending in '/'")
	}
	r, err := tufrepo.Open(repoDir)
	if err != nil {
		return err
	}
	defer r.Close()
	var failed []string
	changed := false
	for _, cat := range cats {
		body, domains, err := fetchURLCategory(ctx, client, source+cat+".tar.gz")
		if err != nil {
			failed = append(failed, fmt.Sprintf("%s: %v", cat, err))
			fmt.Fprintf(stdout, "%s: kept the last signed list (%v)\n", cat, err)
			continue
		}
		path := URLCategoryTarget(cat)
		dest := filepath.Join(repoDir, "targets", filepath.FromSlash(path))
		if old, err := os.ReadFile(dest); err == nil && bytes.Equal(old, body) {
			if _, signed := r.Delegated[tufrepo.ClassFeeds].Signed.Targets[path]; signed {
				fmt.Fprintf(stdout, "%s: unchanged (%d domains)\n", cat, domains)
				continue
			}
		}
		if err := os.MkdirAll(filepath.Dir(dest), 0o755); err != nil {
			return err
		}
		if err := os.WriteFile(dest, body, 0o644); err != nil {
			return err
		}
		version := now.UTC().Format("2006.1.2.1504")
		if _, err := r.AddTarget(path, body, tufrepo.Custom{Class: tufrepo.ClassFeeds, Version: version, Channel: tufrepo.ChannelStable}); err != nil {
			return fmt.Errorf("%s: %w", cat, err)
		}
		changed = true
		fmt.Fprintf(stdout, "%s: signed version %s (%d domains)\n", cat, version, domains)
	}
	if !changed && r.Delegated[tufrepo.ClassFeeds].Signed.Expires.Before(now.Add(resignBefore)) {
		if err := r.Resign(tufrepo.ClassFeeds); err != nil {
			return err
		}
		fmt.Fprintln(stdout, "feeds delegation re-signed (near expiry)")
	}
	if len(failed) > 0 {
		return fmt.Errorf("%d categor(ies) not refreshed: %s", len(failed), strings.Join(failed, "; "))
	}
	return nil
}

// fetchURLCategory downloads an archive and counts its domains with the appliances' reader:
// what is signed is what appliances accept.
func fetchURLCategory(ctx context.Context, client *http.Client, url string) ([]byte, int, error) {
	ctx, cancel := context.WithTimeout(ctx, 15*time.Minute)
	defer cancel()
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, url, nil)
	if err != nil {
		return nil, 0, err
	}
	req.Header.Set("User-Agent", "gencore-release")
	resp, err := client.Do(req)
	if err != nil {
		return nil, 0, err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return nil, 0, fmt.Errorf("HTTP %s", resp.Status)
	}
	body, err := io.ReadAll(io.LimitReader(resp.Body, urlcat.MaxArchive+1))
	if err != nil {
		return nil, 0, err
	}
	if len(body) > urlcat.MaxArchive {
		return nil, 0, fmt.Errorf("larger than %d MiB", urlcat.MaxArchive>>20)
	}
	n := 0
	if err := urlcat.ScanUT1(bytes.NewReader(body), func(string) { n++ }); err != nil {
		return nil, 0, err
	}
	if n == 0 {
		return nil, 0, errors.New("the list has no domains")
	}
	return body, n, nil
}
