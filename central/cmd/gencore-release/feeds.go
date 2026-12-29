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
	"slices"
	"strings"
	"time"

	"github.com/gencore/ngfw/pkg/feedlist"
	"github.com/gencore/ngfw/pkg/tufrepo"
	"github.com/gencore/ngfw/pkg/urlcat"
)

// feedFlag collects --feed name=https://... values.
type feedFlag []feedSource

type feedSource struct {
	name, url string
	domain    bool // a domain feed (ADR-0148): feeds/domains/<name>.txt
	// tor: url is CollecTor's exit-lists directory; the newest list in it is the feed (ENG-05).
	tor bool
}

// collectorExitLists is where the Tor Project's CollecTor publishes TorDNSEL exit lists, one
// full list an hour (CC0, licence register). The bulk list on check.torproject.org holds the
// same addresses but states no licence, so it is not used.
const collectorExitLists = "https://collector.torproject.org/recent/exit-lists/"

// torExitsMaxAge: an exit list older than this is stale (CollecTor writes one an hour).
const torExitsMaxAge = 6 * time.Hour

// torExitsFlag collects --tor-exits name values.
type torExitsFlag struct{ feeds *feedFlag }

func (f torExitsFlag) String() string { return "" }

func (f torExitsFlag) Set(v string) error {
	if !feedNameRe.MatchString(v) {
		return errors.New("--tor-exits takes a feed name (letters, digits, '.', '_', '-')")
	}
	*f.feeds = append(*f.feeds, feedSource{name: v, url: collectorExitLists, tor: true})
	return nil
}

var exitListName = regexp.MustCompile(`href="(\d{4}-\d{2}-\d{2}-\d{2}-\d{2}-\d{2})"`)

// newestExitList finds the newest exit list in CollecTor's directory listing; a newest one
// older than torExitsMaxAge is an error (CollecTor has stopped, the feed would go stale).
func newestExitList(ctx context.Context, client *http.Client, dir string, now time.Time) (string, error) {
	body, err := fetchFeed(ctx, client, dir)
	if err != nil {
		return "", err
	}
	newest := ""
	for _, m := range exitListName.FindAllSubmatch(body, -1) {
		if n := string(m[1]); n > newest {
			newest = n
		}
	}
	if newest == "" {
		return "", errors.New("no exit list in the CollecTor directory")
	}
	at, err := time.Parse("2006-01-02-15-04-05", newest)
	if err != nil {
		return "", err
	}
	if now.Sub(at) > torExitsMaxAge {
		return "", fmt.Errorf("the newest exit list is from %s, older than %s", at.Format(time.RFC3339), torExitsMaxAge)
	}
	return strings.TrimRight(dir, "/") + "/" + newest, nil
}

// domainFeedFlag collects --domain-feed name=https://... values.
type domainFeedFlag struct{ feeds *feedFlag }

func (f domainFeedFlag) String() string { return "" }

func (f domainFeedFlag) Set(v string) error {
	name, url, ok := strings.Cut(v, "=")
	if !ok || !urlcat.FeedNameRe.MatchString(name) || !strings.HasPrefix(url, "https://") {
		return errors.New("--domain-feed takes name=https://url (name: lower-case letters, digits, '_', '-', up to 26)")
	}
	*f.feeds = append(*f.feeds, feedSource{name: name, url: url, domain: true})
	return nil
}

var feedNameRe = regexp.MustCompile(`^[a-zA-Z0-9_.-]{1,64}$`)

func (f *feedFlag) String() string { return fmt.Sprint(*f) }

func (f *feedFlag) Set(v string) error {
	name, url, ok := strings.Cut(v, "=")
	if !ok || !feedNameRe.MatchString(name) || !strings.HasPrefix(url, "https://") {
		return errors.New("--feed takes name=https://url (name: letters, digits, '.', '_', '-')")
	}
	*f = append(*f, feedSource{name: name, url: url})
	return nil
}

// refreshFeeds fetches each upstream list, normalises it with the appliances' parser, and signs
// feeds/<name>.txt into the feeds delegation when its content changed (ENG-05, ADR-0088 §3).
// Unchanged feeds are left alone; the delegation is re-signed when it would otherwise expire
// within resignBefore, so appliances keep trusting the copies they have. A failing source keeps
// its last signed list and makes the command fail after the others are done, for the timer's
// alerting.
func refreshFeeds(ctx context.Context, repoDir string, feeds []feedSource, client *http.Client, now time.Time, resignBefore time.Duration, stdout io.Writer) error {
	if len(feeds) == 0 {
		return errors.New("name at least one --feed or --domain-feed name=https://url, or --tor-exits name")
	}
	r, err := tufrepo.Open(repoDir)
	if err != nil {
		return err
	}
	defer r.Close()
	var failed []string
	changed := false
	for _, f := range feeds {
		normalise, path, unit := fetchNormalised, "feeds/"+f.name+".txt", "networks"
		if f.domain {
			normalise, path, unit = fetchDomains, "feeds/domains/"+f.name+".txt", "domains"
		}
		url := f.url
		if f.tor {
			if url, err = newestExitList(ctx, client, f.url, now); err != nil {
				failed = append(failed, fmt.Sprintf("%s: %v", f.name, err))
				fmt.Fprintf(stdout, "%s: kept the last signed list (%v)\n", f.name, err)
				continue
			}
		}
		nets, err := normalise(ctx, client, url)
		if err != nil {
			failed = append(failed, fmt.Sprintf("%s: %v", f.name, err))
			fmt.Fprintf(stdout, "%s: kept the last signed list (%v)\n", f.name, err)
			continue
		}
		dest := filepath.Join(repoDir, "targets", filepath.FromSlash(path))
		if old, err := os.ReadFile(dest); err == nil && bytes.Equal(old, nets) {
			if _, signed := r.Delegated[tufrepo.ClassFeeds].Signed.Targets[path]; signed {
				fmt.Fprintf(stdout, "%s: unchanged (%d %s)\n", f.name, bytes.Count(nets, []byte("\n")), unit)
				continue
			}
		}
		if err := os.MkdirAll(filepath.Dir(dest), 0o755); err != nil {
			return err
		}
		if err := os.WriteFile(dest, nets, 0o644); err != nil {
			return err
		}
		// Dotted numeric and increasing: the UTC time of the refresh.
		version := now.UTC().Format("2006.1.2.1504")
		if _, err := r.AddTarget(path, nets, tufrepo.Custom{Class: tufrepo.ClassFeeds, Version: version, Channel: tufrepo.ChannelStable}); err != nil {
			return fmt.Errorf("%s: %w", f.name, err)
		}
		changed = true
		fmt.Fprintf(stdout, "%s: signed version %s (%d %s)\n", f.name, version, bytes.Count(nets, []byte("\n")), unit)
	}
	if !changed && r.Delegated[tufrepo.ClassFeeds].Signed.Expires.Before(now.Add(resignBefore)) {
		if err := r.Resign(tufrepo.ClassFeeds); err != nil {
			return err
		}
		fmt.Fprintln(stdout, "feeds delegation re-signed (near expiry)")
	}
	if len(failed) > 0 {
		return fmt.Errorf("%d feed(s) not refreshed: %s", len(failed), strings.Join(failed, "; "))
	}
	return nil
}

// fetchNormalised downloads a list and returns it as appliances store it: one network per line,
// merged.
func fetchNormalised(ctx context.Context, client *http.Client, url string) ([]byte, error) {
	body, err := fetchFeed(ctx, client, url)
	if err != nil {
		return nil, err
	}
	ps, err := feedlist.Parse(body)
	if err != nil {
		return nil, err
	}
	return feedlist.Format(ps), nil
}

// fetchDomains downloads a domain list and returns it as appliances read it (ADR-0148): one
// domain per line, sorted, without duplicates, read with the appliances' parser.
func fetchDomains(ctx context.Context, client *http.Client, url string) ([]byte, error) {
	body, err := fetchFeed(ctx, client, url)
	if err != nil {
		return nil, err
	}
	var ds []string
	if err := urlcat.ScanFeed(bytes.NewReader(body), func(d string) { ds = append(ds, d) }); err != nil {
		return nil, err
	}
	if len(ds) == 0 {
		return nil, errors.New("the list has no domains")
	}
	slices.Sort(ds)
	ds = slices.Compact(ds)
	return []byte(strings.Join(ds, "\n") + "\n"), nil
}

func fetchFeed(ctx context.Context, client *http.Client, url string) ([]byte, error) {
	ctx, cancel := context.WithTimeout(ctx, 2*time.Minute)
	defer cancel()
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, url, nil)
	if err != nil {
		return nil, err
	}
	req.Header.Set("User-Agent", "gencore-release")
	resp, err := client.Do(req)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("HTTP %s", resp.Status)
	}
	body, err := io.ReadAll(io.LimitReader(resp.Body, feedlist.MaxBytes+1))
	if err != nil {
		return nil, err
	}
	if len(body) > feedlist.MaxBytes {
		return nil, fmt.Errorf("larger than %d MiB", feedlist.MaxBytes>>20)
	}
	return body, nil
}
