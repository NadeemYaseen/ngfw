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
	"strings"
	"time"

	"github.com/gencore/ngfw/pkg/rulefeed"
	"github.com/gencore/ngfw/pkg/tufrepo"
)

// Rule feeds for appliances that take them from the update repository (IDS-06, ADR-0037
// addendum): a suricata-rules feed without a URL installs rulesets/<name>.tar.gz (or .rules).

// rulesetTarget is the target path of a rule feed: archives keep .tar.gz, plain files .rules.
func rulesetTarget(name string, body []byte) string {
	if len(body) >= 2 && body[0] == 0x1f && body[1] == 0x8b {
		return tufrepo.ClassRulesets + "/" + name + ".tar.gz"
	}
	return tufrepo.ClassRulesets + "/" + name + ".rules"
}

// refreshRulesets fetches each rule feed, checks it with the appliances' reader and signs it
// into the rulesets delegation when it changed, as refreshFeeds does for IP feeds. A failing
// feed keeps its last signed copy and fails the run after the others.
func refreshRulesets(ctx context.Context, repoDir string, feeds []feedSource, client *http.Client, now time.Time, resignBefore time.Duration, stdout io.Writer) error {
	if len(feeds) == 0 {
		return errors.New("name at least one --ruleset name=https://url")
	}
	r, err := tufrepo.Open(repoDir)
	if err != nil {
		return err
	}
	defer r.Close()
	var failed []string
	changed := false
	for _, f := range feeds {
		body, n, err := fetchRuleset(ctx, client, f)
		if err != nil {
			failed = append(failed, fmt.Sprintf("%s: %v", f.name, err))
			fmt.Fprintf(stdout, "%s: kept the last signed ruleset (%v)\n", f.name, err)
			continue
		}
		path := rulesetTarget(f.name, body)
		dest := filepath.Join(repoDir, "targets", filepath.FromSlash(path))
		if old, err := os.ReadFile(dest); err == nil && bytes.Equal(old, body) {
			if _, signed := r.Delegated[tufrepo.ClassRulesets].Signed.Targets[path]; signed {
				fmt.Fprintf(stdout, "%s: unchanged (%d rules)\n", f.name, n)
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
		if _, err := r.AddTarget(path, body, tufrepo.Custom{Class: tufrepo.ClassRulesets, Version: version, Channel: tufrepo.ChannelStable}); err != nil {
			return fmt.Errorf("%s: %w", f.name, err)
		}
		// A feed that changed from a plain file to an archive (or back) leaves one target.
		for _, other := range []string{tufrepo.ClassRulesets + "/" + f.name + ".tar.gz", tufrepo.ClassRulesets + "/" + f.name + ".rules"} {
			if other != path {
				if _, signed := r.Delegated[tufrepo.ClassRulesets].Signed.Targets[other]; signed {
					if err := r.RemoveTarget(other); err != nil {
						return err
					}
					_ = os.Remove(filepath.Join(repoDir, "targets", filepath.FromSlash(other)))
				}
			}
		}
		changed = true
		fmt.Fprintf(stdout, "%s: signed version %s (%d rules)\n", f.name, version, n)
	}
	if !changed && r.Delegated[tufrepo.ClassRulesets].Signed.Expires.Before(now.Add(resignBefore)) {
		if err := r.Resign(tufrepo.ClassRulesets); err != nil {
			return err
		}
		fmt.Fprintln(stdout, "rulesets delegation re-signed (near expiry)")
	}
	if len(failed) > 0 {
		return fmt.Errorf("%d ruleset(s) not refreshed: %s", len(failed), strings.Join(failed, "; "))
	}
	return nil
}

func fetchRuleset(ctx context.Context, client *http.Client, f feedSource) ([]byte, int, error) {
	ctx, cancel := context.WithTimeout(ctx, 15*time.Minute)
	defer cancel()
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, f.url, nil)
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
	body, err := io.ReadAll(io.LimitReader(resp.Body, rulefeed.MaxBytes+1))
	if err != nil {
		return nil, 0, err
	}
	n, err := rulefeed.Check(f.name, body)
	return body, n, err
}
