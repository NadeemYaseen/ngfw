package urlcat

import (
	"bufio"
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"strings"

	"github.com/gencore/ngfw/pkg/urlcat"
)

// RPZ zones for the categories the DNS resolver enforces (ADR-0094 §3).

// MaxDNSDomains bounds the domains of all DNS zones together: the resolver holds them in memory.
const MaxDNSDomains = 2_000_000

// DNS states of a category.
const (
	DNSEnforced = "enforced"  // its zone holds its list
	DNSPending  = "pending"   // no list yet: an empty zone
	DNSTooLarge = "too_large" // over MaxDNSDomains with the smaller ones: an empty zone
)

// zoneSuffix ends the zone files the manager owns in the RPZ directory.
const zoneSuffix = ".cat.gencore.zone"

func (m *Manager) zonePath(cat string) string {
	return filepath.Join(m.o.RPZDir, cat+zoneSuffix)
}

// dnsPlan decides each DNS category's state: lists in, smallest first, while the total stays
// within MaxDNSDomains. m.mu is held.
func (m *Manager) dnsPlan(want []string) map[string]string {
	out := map[string]string{}
	var have []string
	for _, n := range want {
		if c := m.cats[n]; c != nil && c.have {
			have = append(have, n)
		} else {
			out[n] = DNSPending
		}
	}
	slices.SortFunc(have, func(a, b string) int {
		if d := m.cats[a].domains - m.cats[b].domains; d != 0 {
			return d
		}
		return strings.Compare(a, b)
	})
	total := 0
	for _, n := range have {
		if total+m.cats[n].domains > MaxDNSDomains {
			out[n] = DNSTooLarge
			continue
		}
		total += m.cats[n].domains
		out[n] = DNSEnforced
	}
	return out
}

// syncZones writes the zones whose content changed and removes those no longer used; it
// returns the zone names (with the trailing dot) to reload.
func (m *Manager) syncZones(want []string) []string {
	if m.o.RPZDir == "" {
		return nil
	}
	m.mu.Lock()
	plan := m.dnsPlan(want)
	keys := map[string]string{}
	for n, st := range plan {
		keys[n] = st
		if st == DNSEnforced {
			keys[n] = st + " " + m.cats[n].modified + fmt.Sprint(" ", m.cats[n].domains)
		}
	}
	m.dns = plan
	written := m.zones
	m.mu.Unlock()

	var reload []string
	next := map[string]string{}
	for n, key := range keys {
		if _, err := os.Stat(m.zonePath(n)); err == nil && written[n] == key {
			next[n] = key
			continue
		}
		if err := m.writeZone(n, key != DNSPending && key != DNSTooLarge); err != nil {
			m.o.Logger.Warn("writing the DNS zone of a URL category", "category", n, "err", err)
			continue
		}
		next[n] = key
		reload = append(reload, n+".cat.gencore.")
	}
	// Zones of categories no longer blocked by DNS: the resolver's configuration drops them.
	if old, err := filepath.Glob(filepath.Join(m.o.RPZDir, "*"+zoneSuffix)); err == nil {
		for _, f := range old {
			if _, ok := keys[strings.TrimSuffix(filepath.Base(f), zoneSuffix)]; !ok {
				_ = os.Remove(f)
			}
		}
	}
	m.mu.Lock()
	m.zones = next
	m.mu.Unlock()
	slices.Sort(reload)
	return reload
}

// writeZone writes a category's RPZ zone: each domain and its subdomains answer NXDOMAIN
// (CNAME .). Empty: only the SOA and NS records, so the resolver starts with it.
func (m *Manager) writeZone(cat string, withList bool) error {
	if err := os.MkdirAll(m.o.RPZDir, 0o750); err != nil {
		return err
	}
	tmp, err := os.CreateTemp(m.o.RPZDir, "."+cat+".*")
	if err != nil {
		return err
	}
	defer os.Remove(tmp.Name())
	bw := bufio.NewWriterSize(tmp, 1<<20)
	fmt.Fprintf(bw, "$ORIGIN %s.cat.gencore.\n$TTL 300\n@ SOA localhost. hostmaster.localhost. 1 3600 600 86400 300\n@ NS localhost.\n", cat)
	if withList {
		f, err := os.Open(m.archivePath(cat))
		if err != nil {
			_ = tmp.Close()
			return err
		}
		err = urlcat.ScanUT1(f, func(d string) {
			fmt.Fprintf(bw, "%s CNAME .\n*.%s CNAME .\n", d, d)
		})
		_ = f.Close()
		if err != nil {
			_ = tmp.Close()
			return err
		}
	}
	if err := bw.Flush(); err != nil {
		_ = tmp.Close()
		return err
	}
	if err := tmp.Chmod(0o644); err != nil { // public list data; the resolver runs as its own user
		_ = tmp.Close()
		return err
	}
	if err := tmp.Close(); err != nil {
		return err
	}
	return os.Rename(tmp.Name(), m.zonePath(cat))
}
