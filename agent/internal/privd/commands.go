package privd

import (
	"fmt"
	"io/fs"
	"net/netip"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strconv"
	"strings"
)

// Commands privd runs for the agent (OS-06 step B3, ADR-0158). The agent sends the argument
// vector it would have run itself; privd runs it only if it matches one of these templates
// word for word. A word in braces is a typed slot checked by slotOK; anything else is literal.
// There is no shell and no slot for a program, an option or a free-form string.
var commandTemplates = [][]string{
	// Diagnostics in the data-plane namespace (DIAG-01).
	{"ip", "netns", "exec", "{netns}", "ping", "-n", "-c", "{count}", "-W", "2", "--", "{host}"},
	{"ip", "netns", "exec", "{netns}", "traceroute", "-n", "-q", "1", "-w", "2", "-m", "20", "--", "{host}"},
	// Routes FRR learned (learned.Reader) and FRR's state (routestate).
	{"ip", "{family}", "-j", "-n", "{netns}", "route", "show", "proto", "{word}"},
	{"ip", "netns", "exec", "{netns}", "vtysh", "-c", "{vtysh-show}"},
	// Unbound's local zones after a change.
	{"unbound-control", "-c", "/etc/unbound/unbound.conf", "auth_zone_reload", "{dnsname}"},
	// Host name and time zone (hostident).
	{"hostnamectl", "hostname"},
	{"hostnamectl", "set-hostname", "{hostname}"},
	{"timedatectl", "show", "-p", "Timezone", "--value"},
	{"timedatectl", "set-timezone", "{timezone}"},
	// The namespace's services after VPP recreated their interfaces, and reboot after an update.
	{"systemctl", "try-restart", "{unit}"},
	{"systemctl", "reboot"},
	// GencoreOS A/B updates (osslot, updater) and the ESP update (bootsec).
	{"rauc", "status", "--detailed", "--output-format=json"},
	{"rauc", "info", "--output-format=shell", "{bundle}"},
	{"rauc", "install", "{bundle}"},
	{"rauc", "status", "mark-good", "booted"},
	{"touch", "/run/gencore-os/boot-good"}, // osslot.DefaultMarker, after mark-good (B4)
	{"/usr/lib/gencore-os/esp-update"},
}

var (
	reWord     = regexp.MustCompile(`^[a-z0-9]{1,16}$`)
	reHost     = regexp.MustCompile(`^[A-Za-z0-9]([A-Za-z0-9.-]{0,252})$`)
	reVtysh    = regexp.MustCompile(`^show [A-Za-z0-9 ._:/-]{1,200}$`)
	reDNSName  = regexp.MustCompile(`^([A-Za-z0-9_]([A-Za-z0-9_-]{0,62})\.)*[A-Za-z0-9_]([A-Za-z0-9_-]{0,62})\.?$`)
	reHostname = regexp.MustCompile(`^[A-Za-z0-9]([A-Za-z0-9-]{0,62})$`)
	reBundle   = regexp.MustCompile(`^(update\.raucb|[0-9a-f]{64})$`)
	reTimezone = regexp.MustCompile(`^[A-Za-z][A-Za-z0-9_+-]{0,30}(/[A-Za-z0-9_+-]{1,30}){0,2}$`)
)

// CommandPolicy is what the slots may hold on this appliance.
type CommandPolicy struct {
	// Netns is the data-plane namespace's name (ip netns).
	Netns string
	// Units may be restarted with try-restart (the engines' units).
	Units []string
	// BundleDirs hold the update bundles the agent may install (<data_dir>/os-upload and
	// <data_dir>/updater/downloads); a bundle must be a regular file directly in one of them.
	BundleDirs []string
	// ZoneinfoDir checks time zones (default /usr/share/zoneinfo).
	ZoneinfoDir string
}

// commandAllowed reports whether argv matches a template.
func (p CommandPolicy) commandAllowed(argv []string) error {
	for _, t := range commandTemplates {
		if len(t) != len(argv) || t[0] != argv[0] {
			continue
		}
		ok := true
		for i, w := range t {
			if strings.HasPrefix(w, "{") {
				if !p.slotOK(w, argv[i]) {
					ok = false
					break
				}
			} else if w != argv[i] {
				ok = false
				break
			}
		}
		if ok {
			return nil
		}
	}
	return fmt.Errorf("command %q is not one privd runs", strings.Join(argv, " "))
}

func (p CommandPolicy) slotOK(slot, v string) bool {
	switch slot {
	case "{netns}":
		return p.Netns != "" && v == p.Netns
	case "{count}":
		n, err := strconv.Atoi(v)
		return err == nil && n >= 1 && n <= 20 && strconv.Itoa(n) == v
	case "{host}":
		// An IP address or a host name; never an option.
		if _, err := netip.ParseAddr(v); err == nil {
			return true
		}
		return reHost.MatchString(v)
	case "{family}":
		return v == "-4" || v == "-6"
	case "{word}":
		return reWord.MatchString(v)
	case "{vtysh-show}":
		return reVtysh.MatchString(v) && !strings.Contains(v, "  ")
	case "{dnsname}":
		return len(v) <= 253 && reDNSName.MatchString(v)
	case "{hostname}":
		return reHostname.MatchString(v)
	case "{timezone}":
		if !reTimezone.MatchString(v) || strings.Contains(v, "..") {
			return false
		}
		dir := p.ZoneinfoDir
		if dir == "" {
			dir = "/usr/share/zoneinfo"
		}
		fi, err := os.Stat(filepath.Join(dir, v))
		return err == nil && fi.Mode().IsRegular()
	case "{unit}":
		return slices.Contains(p.Units, v)
	case "{bundle}":
		// The web UI's upload (osslot: update.raucb) or a verified download (updater: its SHA-256).
		if !filepath.IsAbs(v) || filepath.Clean(v) != v || !reBundle.MatchString(filepath.Base(v)) {
			return false
		}
		if !slices.Contains(p.BundleDirs, filepath.Dir(v)) {
			return false
		}
		fi, err := os.Lstat(v)
		return err == nil && fi.Mode().Type() == 0 && fi.Mode()&fs.ModeSymlink == 0
	}
	return false
}
