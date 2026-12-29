package updater

import (
	"bufio"
	"context"
	"errors"
	"fmt"
	"io"
	"os"
	"path"
	"path/filepath"
	"strings"
	"time"

	"github.com/gencore/ngfw/agent/internal/osslot"
	"github.com/gencore/ngfw/agent/internal/runner"
	"github.com/gencore/ngfw/pkg/feedlist"
	"github.com/gencore/ngfw/pkg/geoip"
	"github.com/gencore/ngfw/pkg/rulefeed"
	"github.com/gencore/ngfw/pkg/tufrepo"
	"github.com/gencore/ngfw/pkg/urlcat"
)

// DefaultRAUCSystemConf is where RAUC keeps the slot's compatible string.
const DefaultRAUCSystemConf = "/etc/rauc/system.conf"

// RAUC installs GencoreOS bundles into the inactive slot by running `rauc install` as a separate
// process (RAUC is LGPL-2.1 and never linked). RAUC verifies the bundle's CMS signature against
// its own keyring (the GencoreOS Root CA) independently of TUF. Activation needs a reboot;
// marking the new slot good after boot is OS-03's health check.
type RAUC struct {
	// Command defaults to "rauc".
	Command string
	// Exec runs it (privd once the agent runs without root, ADR-0158); nil: here.
	Exec runner.Runner
	// Pending, when set, records the installed version and the slot booted now, so the agent
	// can tell after the reboot whether the update took or was rolled back (osslot.Check).
	Pending string
	// Encrypted reports whether the data partition is encrypted (bootsec); a release that
	// cannot open it is refused before the slot is written (ADR-0131 §7). nil: not encrypted.
	Encrypted func() bool
}

// Install implements Installer.
func (r RAUC) Install(ctx context.Context, file string, t Target) (bool, error) {
	cmd := r.Command
	if cmd == "" {
		cmd = "rauc"
	}
	if r.Encrypted != nil && r.Encrypted() {
		if _, err := osslot.InspectBundle(ctx, r.Exec, cmd, file, true); err != nil {
			return false, err
		}
	}
	out, err := runner.Or(r.Exec).CombinedOutput(ctx, cmd, "install", file)
	if err != nil {
		return false, fmt.Errorf("rauc install: %v: %s", err, tail(out, 512))
	}
	if r.Pending != "" {
		if err := osslot.Record(r.Pending, t.Custom.Version, osslot.DefaultCmdline, osslot.DefaultBootID, time.Now()); err != nil {
			return true, fmt.Errorf("installed, but the record for the reboot failed: %w", err)
		}
	}
	return true, nil
}

func tail(b []byte, n int) string {
	s := strings.TrimSpace(string(b))
	if len(s) > n {
		s = "..." + s[len(s)-n:]
	}
	return s
}

// ReadCompatible returns the compatible= value of RAUC's [system] section.
func ReadCompatible(systemConf string) (string, error) {
	f, err := os.Open(systemConf)
	if err != nil {
		return "", err
	}
	defer f.Close()
	sc := bufio.NewScanner(f)
	section := ""
	for sc.Scan() {
		line := strings.TrimSpace(sc.Text())
		switch {
		case strings.HasPrefix(line, "[") && strings.HasSuffix(line, "]"):
			section = line
		case section == "[system]":
			if k, v, ok := strings.Cut(line, "="); ok && strings.TrimSpace(k) == "compatible" {
				return strings.TrimSpace(v), nil
			}
		}
	}
	if err := sc.Err(); err != nil {
		return "", err
	}
	return "", fmt.Errorf("%s: no compatible= in [system]", systemConf)
}

// GeoIP installs DB-IP Lite files delivered through TUF (TEL-08): the target's file name picks
// the destination, the file must load on its own, and it replaces the live file atomically. The
// agent's GeoIP holder picks the change up on its next reload (OnInstalled can force one).
type GeoIP struct {
	// Country and ASN are the live file paths (agent.json telemetry.geoip_*_file).
	Country, ASN string
	// OnInstalled is called after a file was replaced.
	OnInstalled func()
}

// Install implements Installer.
func (g GeoIP) Install(_ context.Context, file string, t Target) (bool, error) {
	var dest string
	isCountry := false
	switch path.Base(t.Path) {
	case geoip.Files["country"]:
		dest, isCountry = g.Country, true
	case geoip.Files["asn"]:
		dest = g.ASN
	default:
		return false, fmt.Errorf("unknown GeoIP file %q (expected %s or %s)", path.Base(t.Path), geoip.Files["country"], geoip.Files["asn"])
	}
	if dest == "" {
		return false, errors.New("this appliance has no destination configured for that GeoIP file")
	}
	f, err := os.Open(file)
	if err != nil {
		return false, err
	}
	if isCountry {
		_, err = geoip.Load(f, nil)
	} else {
		_, err = geoip.Load(nil, f)
	}
	f.Close()
	if err != nil {
		return false, fmt.Errorf("file does not load: %w", err)
	}
	if err := copyAtomic(file, dest); err != nil {
		return false, err
	}
	if g.OnInstalled != nil {
		g.OnInstalled()
	}
	return false, nil
}

// copyAtomic copies src next to dst and renames it into place (src may be on another file system).
func copyAtomic(src, dst string) error {
	if err := os.MkdirAll(filepath.Dir(dst), 0o755); err != nil {
		return err
	}
	in, err := os.Open(src)
	if err != nil {
		return err
	}
	defer in.Close()
	tmp, err := os.CreateTemp(filepath.Dir(dst), "."+filepath.Base(dst)+".new*")
	if err != nil {
		return err
	}
	defer os.Remove(tmp.Name())
	if _, err := io.Copy(tmp, in); err != nil {
		tmp.Close()
		return err
	}
	if err := tmp.Chmod(0o644); err != nil {
		tmp.Close()
		return err
	}
	if err := tmp.Sync(); err != nil {
		tmp.Close()
		return err
	}
	if err := tmp.Close(); err != nil {
		return err
	}
	return os.Rename(tmp.Name(), dst)
}

// Feeds installs threat-intelligence IP feeds from the update repository (ADR-0088 §3):
// targets feeds/<name>.txt, checked with the appliance's own parser before they replace the copy
// in Dir.
type Feeds struct {
	// Dir is the threat feed manager's update directory (<data_dir>/feeds/update).
	Dir string
	// OnInstalled is called with the feed's name after its copy was replaced.
	OnInstalled func(name string)
	// URLCategories takes the URL category lists of the class (feeds/urlcat/...); nil: none.
	URLCategories *URLCategories
}

// Wants implements Wanter: every IP threat feed; a URL category list or a domain feed when the
// appliance uses it from the repository.
func (f Feeds) Wants(p string) bool {
	cat, ok := urlCategoryOf(p)
	if !ok {
		cat, ok = domainFeedOf(p)
	}
	if ok {
		return f.URLCategories != nil && f.URLCategories.Wants != nil && f.URLCategories.Wants(cat)
	}
	return !strings.HasPrefix(p, URLCategoryPrefix) && !strings.HasPrefix(p, DomainFeedPrefix)
}

// Install implements Installer.
func (f Feeds) Install(ctx context.Context, file string, t Target) (bool, error) {
	if strings.HasPrefix(t.Path, URLCategoryPrefix) || strings.HasPrefix(t.Path, DomainFeedPrefix) {
		if f.URLCategories == nil {
			return false, fmt.Errorf("%s: this appliance takes no URL category lists", t.Path)
		}
		return f.URLCategories.Install(ctx, file, t)
	}
	base := path.Base(t.Path)
	name, ok := strings.CutSuffix(base, ".txt")
	if !ok || name == "" || strings.ContainsAny(name, "/\\") || strings.HasPrefix(name, ".") {
		return false, fmt.Errorf("feed target %q is not <name>.txt", t.Path)
	}
	b, err := os.ReadFile(file)
	if err != nil {
		return false, err
	}
	if _, err := feedlist.Parse(b); err != nil {
		return false, fmt.Errorf("feed %s does not parse: %w", name, err)
	}
	if err := os.MkdirAll(f.Dir, 0o750); err != nil {
		return false, err
	}
	if err := copyAtomic(file, filepath.Join(f.Dir, base)); err != nil {
		return false, err
	}
	if f.OnInstalled != nil {
		f.OnInstalled(name)
	}
	return false, nil
}

// URLCategories installs URL category lists from the update repository (ADR-0089 §5): targets
// feeds/urlcat/<category>.tar.gz, read with the appliance's own reader before they replace the
// copy in Dir. Only the categories the appliance uses are wanted.
type URLCategories struct {
	// Dir is the URL category manager's update directory (<data_dir>/urlcat/update).
	Dir string
	// Wants reports whether the appliance uses a category from the update repository.
	Wants func(category string) bool
	// OnInstalled is called with the category after its copy was replaced.
	OnInstalled func(category string)
}

// URLCategoryPrefix starts the target paths of URL category lists in the feeds class.
const URLCategoryPrefix = "feeds/urlcat/"

// DomainFeedPrefix starts the target paths of domain feeds (feeds/domains/<name>.txt, ADR-0148):
// the URL category manager uses them as the category feed-<name>.
const DomainFeedPrefix = "feeds/domains/"

// domainFeedOf returns the category of a domain feed target.
func domainFeedOf(p string) (string, bool) {
	rest, ok := strings.CutPrefix(p, DomainFeedPrefix)
	if !ok {
		return "", false
	}
	name, ok := strings.CutSuffix(rest, ".txt")
	if !ok || !urlcat.FeedNameRe.MatchString(name) {
		return "", false
	}
	return urlcat.FeedCategory(name), true
}

func urlCategoryOf(p string) (string, bool) {
	rest, ok := strings.CutPrefix(p, URLCategoryPrefix)
	if !ok {
		return "", false
	}
	name, ok := strings.CutSuffix(rest, ".tar.gz")
	if !ok || name == "" || strings.ContainsAny(name, "/\\") || strings.HasPrefix(name, ".") {
		return "", false
	}
	return name, true
}

// Install implements Installer: a UT1 archive, or a domain feed's list (stored as
// <category>.list).
func (u URLCategories) Install(_ context.Context, file string, t Target) (bool, error) {
	name, ok := urlCategoryOf(t.Path)
	scan, dst := urlcat.ScanUT1, name+".tar.gz"
	if !ok {
		if name, ok = domainFeedOf(t.Path); ok {
			scan, dst = urlcat.ScanFeed, name+".list"
		}
	}
	if !ok {
		return false, fmt.Errorf("URL category target %q is not %s<category>.tar.gz or %s<feed>.txt", t.Path, URLCategoryPrefix, DomainFeedPrefix)
	}
	f, err := os.Open(file)
	if err != nil {
		return false, err
	}
	n := 0
	err = scan(f, func(string) { n++ })
	_ = f.Close()
	if err == nil && n == 0 {
		err = errors.New("the list has no domains")
	}
	if err != nil {
		return false, fmt.Errorf("URL category %s does not read: %w", name, err)
	}
	if err := os.MkdirAll(u.Dir, 0o750); err != nil {
		return false, err
	}
	if err := copyAtomic(file, filepath.Join(u.Dir, dst)); err != nil {
		return false, err
	}
	if u.OnInstalled != nil {
		u.OnInstalled(name)
	}
	return false, nil
}

// Rulesets installs Suricata rule feeds from the update repository (IDS-06, ADR-0037 addendum):
// targets rulesets/<name>.tar.gz (or .rules), read with the appliance's own reader before they
// replace the copy in Dir/<name>. Only feeds the configuration takes from the repository are
// wanted.
type Rulesets struct {
	// Dir is the ruleset manager's update directory (<data_dir>/rulesets/update).
	Dir string
	// Want reports whether the configuration has a rule feed of this name without a URL.
	Want func(name string) bool
	// OnInstalled is called with the feed's name after its copy was replaced.
	OnInstalled func(name string)
}

func rulesetOf(p string) (string, bool) {
	rest, ok := strings.CutPrefix(p, tufrepo.ClassRulesets+"/")
	if !ok {
		return "", false
	}
	name, ok := strings.CutSuffix(rest, ".tar.gz")
	if !ok {
		name, ok = strings.CutSuffix(rest, ".rules")
	}
	if !ok || name == "" || strings.ContainsAny(name, "/\\") || strings.HasPrefix(name, ".") {
		return "", false
	}
	return name, true
}

// Wants implements Wanter.
func (r Rulesets) Wants(p string) bool {
	name, ok := rulesetOf(p)
	return ok && r.Want != nil && r.Want(name)
}

// Install implements Installer.
func (r Rulesets) Install(_ context.Context, file string, t Target) (bool, error) {
	name, ok := rulesetOf(t.Path)
	if !ok {
		return false, fmt.Errorf("rule feed target %q is not rulesets/<name>.tar.gz or .rules", t.Path)
	}
	b, err := os.ReadFile(file)
	if err != nil {
		return false, err
	}
	if _, err := rulefeed.Check(name, b); err != nil {
		return false, fmt.Errorf("rule feed %s does not read: %w", name, err)
	}
	if err := os.MkdirAll(r.Dir, 0o750); err != nil {
		return false, err
	}
	if err := copyAtomic(file, filepath.Join(r.Dir, name)); err != nil {
		return false, err
	}
	if r.OnInstalled != nil {
		r.OnInstalled(name)
	}
	return false, nil
}
