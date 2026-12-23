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

	"github.com/gencore/ngfw/pkg/feedlist"
	"github.com/gencore/ngfw/pkg/tufrepo"
)

// feedFlag collects --feed name=https://... values.
type feedFlag []feedSource

type feedSource struct{ name, url string }

var feedNameRe = regexp.MustCompile(`^[a-zA-Z0-9_.-]{1,64}$`)

func (f *feedFlag) String() string { return fmt.Sprint(*f) }

func (f *feedFlag) Set(v string) error {
	name, url, ok := strings.Cut(v, "=")
	if !ok || !feedNameRe.MatchString(name) || !strings.HasPrefix(url, "https://") {
		return errors.New("--feed takes name=https://url (name: letters, digits, '.', '_', '-')")
	}
	*f = append(*f, feedSource{name, url})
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
		return errors.New("name at least one --feed name=https://url")
	}
	r, err := tufrepo.Open(repoDir)
	if err != nil {
		return err
	}
	var failed []string
	changed := false
	for _, f := range feeds {
		nets, err := fetchNormalised(ctx, client, f.url)
		if err != nil {
			failed = append(failed, fmt.Sprintf("%s: %v", f.name, err))
			fmt.Fprintf(stdout, "%s: kept the last signed list (%v)\n", f.name, err)
			continue
		}
		path := "feeds/" + f.name + ".txt"
		dest := filepath.Join(repoDir, "targets", "feeds", f.name+".txt")
		if old, err := os.ReadFile(dest); err == nil && bytes.Equal(old, nets) {
			if _, signed := r.Delegated[tufrepo.ClassFeeds].Signed.Targets[path]; signed {
				fmt.Fprintf(stdout, "%s: unchanged (%d networks)\n", f.name, bytes.Count(nets, []byte("\n")))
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
		fmt.Fprintf(stdout, "%s: signed version %s (%d networks)\n", f.name, version, bytes.Count(nets, []byte("\n")))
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
