package updater

import (
	"bufio"
	"context"
	"errors"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path"
	"path/filepath"
	"strings"
	"time"

	"github.com/gencore/ngfw/agent/internal/osslot"
	"github.com/gencore/ngfw/pkg/feedlist"
	"github.com/gencore/ngfw/pkg/geoip"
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
	// Pending, when set, records the installed version and the slot booted now, so the agent
	// can tell after the reboot whether the update took or was rolled back (osslot.Check).
	Pending string
}

// Install implements Installer.
func (r RAUC) Install(ctx context.Context, file string, t Target) (bool, error) {
	cmd := r.Command
	if cmd == "" {
		cmd = "rauc"
	}
	out, err := exec.CommandContext(ctx, cmd, "install", file).CombinedOutput()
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
}

// Install implements Installer.
func (f Feeds) Install(_ context.Context, file string, t Target) (bool, error) {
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
