package main

import (
	"bufio"
	"errors"
	"fmt"
	"io"
	"net/netip"
	"regexp"
	"sort"
	"strings"
)

// Answers are what the operator chose (or auto.conf gave): the target disk, and the keys of the
// bundle installer's install.conf that first boot reads from the new disk's ESP (ADR-0063, 0086).
type Answers struct {
	Disk     string // device path, e.g. /dev/sda
	Hostname string

	MgmtPCI, MgmtAddress, MgmtGateway string // MgmtAddress: dhcp or address/prefix
	DNS                               []string
	WANPCI, WANAddress, WANGateway    string // WANAddress: dhcp or address/prefix
	LANPCI, LANAddress                string
	DMZPCI, DMZAddress                string
	Password                          string // empty: the web UI asks for it
	Done                              string // reboot or poweroff
	// Extra are auto.conf's other install.conf keys (CLICKHOUSE, TIMEZONE, IPS_MODE, ...),
	// passed to first boot as given; install.sh validates them.
	Extra map[string]string
}

// asked are the keys the installer itself handles.
var asked = map[string]bool{"INSTALL_DISK": true, "INSTALL_DONE": true, "HOSTNAME_FW": true, "DNS_SERVERS": true,
	"MGMT_PCI": true, "MGMT_ADDRESS": true, "MGMT_GATEWAY": true, "WAN_PCI": true, "WAN_ADDRESS": true, "WAN_GATEWAY": true,
	"LAN_PCI": true, "LAN_ADDRESS": true, "DMZ_PCI": true, "DMZ_ADDRESS": true, "ADMIN_PASSWORD": true}

// MinPassword is the admin password's minimum length (as install.sh and the agent).
const MinPassword = 12

var reHostname = regexp.MustCompile(`^[a-zA-Z0-9]([a-zA-Z0-9-]{0,61}[a-zA-Z0-9])?$`)

// Conf parses KEY=VALUE lines of a shell-style answers file: comments, blank lines, and values
// bare, in double quotes or in single quotes (no expansion). Unknown keys are kept.
func Conf(r io.Reader) (map[string]string, error) {
	out := map[string]string{}
	sc := bufio.NewScanner(r)
	n := 0
	for sc.Scan() {
		n++
		line := strings.TrimSpace(sc.Text())
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		k, v, ok := strings.Cut(line, "=")
		if !ok || !regexp.MustCompile(`^[A-Z][A-Z0-9_]*$`).MatchString(k) {
			return nil, fmt.Errorf("line %d: not KEY=value", n)
		}
		val, err := unquote(v)
		if err != nil {
			return nil, fmt.Errorf("line %d: %v", n, err)
		}
		out[k] = val
	}
	return out, sc.Err()
}

func unquote(v string) (string, error) {
	v = strings.TrimSpace(v)
	switch {
	case strings.HasPrefix(v, `'`):
		end := strings.Index(v[1:], `'`)
		if end < 0 {
			return "", errors.New("unterminated single quote")
		}
		return v[1 : 1+end], checkRest(v[2+end:])
	case strings.HasPrefix(v, `"`):
		var b strings.Builder
		for i := 1; i < len(v); i++ {
			switch c := v[i]; {
			case c == '\\' && i+1 < len(v):
				i++
				b.WriteByte(v[i])
			case c == '"':
				return b.String(), checkRest(v[i+1:])
			case c == '$' || c == '`':
				return "", errors.New("$ and ` are not expanded; use single quotes")
			default:
				b.WriteByte(c)
			}
		}
		return "", errors.New("unterminated double quote")
	}
	if i := strings.Index(v, " #"); i >= 0 {
		v = strings.TrimSpace(v[:i])
	}
	if strings.ContainsAny(v, " \t$`\"'\\;&|<>(){}") {
		return "", errors.New("quote values with spaces or special characters")
	}
	return v, nil
}

func checkRest(s string) error {
	s = strings.TrimSpace(s)
	if s == "" || strings.HasPrefix(s, "#") {
		return nil
	}
	return errors.New("text after the quoted value")
}

// shellQuote quotes a value for a file that bash sources (first boot does `. install.conf`).
func shellQuote(s string) string {
	return "'" + strings.ReplaceAll(s, "'", `'"'"'`) + "'"
}

// FromConf fills answers from an auto.conf; keys it does not set keep their defaults.
func (a *Answers) FromConf(c map[string]string) {
	set := func(dst *string, key string) {
		if v, ok := c[key]; ok {
			*dst = v
		}
	}
	set(&a.Disk, "INSTALL_DISK")
	set(&a.Done, "INSTALL_DONE")
	set(&a.Hostname, "HOSTNAME_FW")
	set(&a.MgmtPCI, "MGMT_PCI")
	set(&a.MgmtAddress, "MGMT_ADDRESS")
	set(&a.MgmtGateway, "MGMT_GATEWAY")
	set(&a.WANPCI, "WAN_PCI")
	set(&a.WANAddress, "WAN_ADDRESS")
	set(&a.WANGateway, "WAN_GATEWAY")
	set(&a.LANPCI, "LAN_PCI")
	set(&a.LANAddress, "LAN_ADDRESS")
	set(&a.DMZPCI, "DMZ_PCI")
	set(&a.DMZAddress, "DMZ_ADDRESS")
	set(&a.Password, "ADMIN_PASSWORD")
	if v, ok := c["DNS_SERVERS"]; ok {
		a.DNS = strings.Fields(v)
	}
	for k, v := range c {
		if !asked[k] {
			if a.Extra == nil {
				a.Extra = map[string]string{}
			}
			a.Extra[k] = v
		}
	}
}

// Defaults applies ADR-0063's roles by PCI order (management, WAN, LAN, DMZ) where unset.
func (a *Answers) Defaults(ports []Port) {
	free := []string{}
	used := map[string]bool{a.MgmtPCI: true, a.WANPCI: true, a.LANPCI: true, a.DMZPCI: true}
	for _, p := range ports {
		if !used[p.PCI] {
			free = append(free, p.PCI)
		}
	}
	take := func(dst *string) {
		if *dst == "" && len(free) > 0 {
			*dst, free = free[0], free[1:]
		}
	}
	take(&a.MgmtPCI)
	take(&a.WANPCI)
	take(&a.LANPCI)
	def := func(dst *string, v string) {
		if *dst == "" {
			*dst = v
		}
	}
	def(&a.Hostname, "gencore")
	def(&a.MgmtAddress, "dhcp")
	def(&a.WANAddress, "dhcp")
	def(&a.LANAddress, "192.168.1.1/24")
	def(&a.Done, "reboot")
	if a.DMZPCI != "" {
		def(&a.DMZAddress, "10.20.0.1/24")
	}
	if len(a.DNS) == 0 {
		a.DNS = []string{"1.1.1.1", "9.9.9.9"}
	}
}

// AddressError checks an interface address: dhcp (when allowed) or address/prefix of a host.
func AddressError(v string, dhcp bool) error {
	if dhcp && v == "dhcp" {
		return nil
	}
	p, err := netip.ParsePrefix(v)
	if err != nil || !p.Addr().Is4() {
		if dhcp {
			return fmt.Errorf("%q: give dhcp or an IPv4 address with its prefix, like 192.0.2.10/24", v)
		}
		return fmt.Errorf("%q: give an IPv4 address with its prefix, like 192.168.1.1/24", v)
	}
	if p.Bits() < 31 && (p.Addr() == p.Masked().Addr() || p.Addr() == lastAddr(p)) {
		return fmt.Errorf("%q is the network or broadcast address of its subnet", v)
	}
	return nil
}

func lastAddr(p netip.Prefix) netip.Addr {
	a := p.Masked().Addr().As4()
	host := uint32(1)<<(32-p.Bits()) - 1
	v := uint32(a[0])<<24 | uint32(a[1])<<16 | uint32(a[2])<<8 | uint32(a[3]) | host
	return netip.AddrFrom4([4]byte{byte(v >> 24), byte(v >> 16), byte(v >> 8), byte(v)})
}

// GatewayError checks a gateway: required with a static address, inside its subnet.
func GatewayError(gw, addr string) error {
	if addr == "dhcp" {
		if gw != "" {
			return errors.New("a gateway is only given with a static address")
		}
		return nil
	}
	if gw == "" {
		return nil // a network without a default route (management only reached locally)
	}
	g, err := netip.ParseAddr(gw)
	if err != nil || !g.Is4() {
		return fmt.Errorf("%q is not an IPv4 address", gw)
	}
	if p, err := netip.ParsePrefix(addr); err == nil && !p.Masked().Contains(g) {
		return fmt.Errorf("gateway %s is not in %s", gw, p.Masked())
	}
	return nil
}

// Validate checks the answers against the machine's disks and ports.
func (a *Answers) Validate(disks []Disk, ports []Port) error {
	var errs []string
	bad := func(format string, v ...any) { errs = append(errs, fmt.Sprintf(format, v...)) }
	known := map[string]bool{}
	for _, p := range ports {
		known[p.PCI] = true
	}
	if !reHostname.MatchString(a.Hostname) {
		bad("host name %q: letters, digits and hyphens, up to 63", a.Hostname)
	}
	if i := slicesIndex(disks, a.Disk); i < 0 {
		bad("disk %q is not one of the disks offered", a.Disk)
	}
	roles := map[string]string{}
	for _, r := range []struct{ name, pci string }{{"management", a.MgmtPCI}, {"WAN", a.WANPCI}, {"LAN", a.LANPCI}, {"DMZ", a.DMZPCI}} {
		if r.pci == "" {
			if r.name != "DMZ" {
				bad("no %s port", r.name)
			}
			continue
		}
		if !known[r.pci] {
			bad("%s port %s is not an Ethernet port of this machine", r.name, r.pci)
		}
		if other, dup := roles[r.pci]; dup {
			bad("port %s is both %s and %s", r.pci, other, r.name)
		}
		roles[r.pci] = r.name
	}
	for _, c := range []struct {
		name, v string
		dhcp    bool
	}{{"management address", a.MgmtAddress, true}, {"WAN address", a.WANAddress, true}, {"LAN address", a.LANAddress, false}} {
		if err := AddressError(c.v, c.dhcp); err != nil {
			bad("%s: %v", c.name, err)
		}
	}
	if a.DMZPCI != "" {
		if err := AddressError(a.DMZAddress, false); err != nil {
			bad("DMZ address: %v", err)
		}
	}
	if err := GatewayError(a.MgmtGateway, a.MgmtAddress); err != nil {
		bad("management gateway: %v", err)
	}
	if err := GatewayError(a.WANGateway, a.WANAddress); err != nil {
		bad("WAN gateway: %v", err)
	}
	for _, d := range a.DNS {
		if _, err := netip.ParseAddr(d); err != nil {
			bad("DNS server %q is not an address", d)
		}
	}
	if a.Password != "" && len(a.Password) < MinPassword {
		bad("the admin password needs %d characters or more (or none: the web UI asks)", MinPassword)
	}
	if a.Done != "reboot" && a.Done != "poweroff" {
		bad("INSTALL_DONE %q: reboot or poweroff", a.Done)
	}
	if len(errs) > 0 {
		return errors.New(strings.Join(errs, "; "))
	}
	return nil
}

func slicesIndex(disks []Disk, path string) int {
	for i, d := range disks {
		if d.Path == path {
			return i
		}
	}
	return -1
}

// InstallConf renders the answers for first boot (gencore/install.conf on the ESP).
func (a *Answers) InstallConf(version string) string {
	kv := map[string]string{
		"HOSTNAME_FW": a.Hostname, "DNS_SERVERS": strings.Join(a.DNS, " "),
		"MGMT_PCI": a.MgmtPCI, "MGMT_ADDRESS": a.MgmtAddress, "MGMT_GATEWAY": a.MgmtGateway,
		"WAN_PCI": a.WANPCI, "WAN_ADDRESS": a.WANAddress, "WAN_GATEWAY": a.WANGateway,
		"LAN_PCI": a.LANPCI, "LAN_ADDRESS": a.LANAddress,
		"DMZ_PCI": a.DMZPCI, "DMZ_ADDRESS": a.DMZAddress,
		"ADMIN_PASSWORD": a.Password,
	}
	for k, v := range a.Extra {
		kv[k] = v
	}
	keys := make([]string, 0, len(kv))
	for k, v := range kv {
		if v != "" {
			keys = append(keys, k)
		}
	}
	sort.Strings(keys)
	var b strings.Builder
	fmt.Fprintf(&b, "# Written by the GencoreOS %s installer (ADR-0086); first boot reads and removes it.\n", version)
	for _, k := range keys {
		fmt.Fprintf(&b, "%s=%s\n", k, shellQuote(kv[k]))
	}
	return b.String()
}
