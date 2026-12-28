// Package cloudboot writes first boot's answers (install.conf, ADR-0063) from a cloud's metadata
// service or a NoCloud seed (OS-09, ADR-0172): the port roles by NIC, the NICs' private
// addresses, the host name, and the user data's own answers.
package cloudboot

import (
	"bytes"
	"compress/gzip"
	"errors"
	"fmt"
	"io"
	"net/netip"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strings"
)

// Kind is where the answers come from.
type Kind string

const (
	None    Kind = ""
	NoCloud Kind = "nocloud"
	AWS     Kind = "aws"
	GCP     Kind = "gcp"
	Azure   Kind = "azure"
)

// MaxUserData is the most user data read (AWS allows 16 KiB, GCP 256 KiB per value).
const MaxUserData = 64 << 10

// MinPassword is the admin password's minimum length (as install.sh and the agent).
const MinPassword = 12

// azureAssetTag is the DMI chassis asset tag of every Azure VM.
const azureAssetTag = "7783-7084-3265-9085-8269-3286-77"

// Detect names the cloud from DMI under root (/sys/class/dmi/id). It does not contact anything.
func Detect(root string) Kind {
	dmi := func(f string) string {
		b, _ := os.ReadFile(filepath.Join(root, "sys/class/dmi/id", f))
		return strings.TrimSpace(string(b))
	}
	switch {
	case dmi("sys_vendor") == "Amazon EC2" || dmi("board_vendor") == "Amazon EC2" ||
		strings.HasPrefix(strings.ToLower(dmi("product_uuid")), "ec2"):
		return AWS
	case dmi("product_name") == "Google Compute Engine":
		return GCP
	case dmi("chassis_asset_tag") == azureAssetTag:
		return Azure
	}
	return None
}

// NIC is a cloud network interface: Index is its device number (AWS) or position (GCP, nic0..).
type NIC struct {
	Index   int
	MAC     string
	Address netip.Prefix // the private address and its subnet's length
	Gateway netip.Addr   // the subnet's router
}

// Meta is what a source tells about the machine.
type Meta struct {
	Kind       Kind
	InstanceID string
	Hostname   string
	UserData   []byte
	NICs       []NIC // empty for NoCloud: the ports go by PCI order
	NTP        []string
}

// Port is one of the machine's Ethernet ports on PCI.
type Port struct {
	PCI, MAC string
}

var (
	reKey      = regexp.MustCompile(`^[A-Z][A-Z0-9_]*$`)
	reHostname = regexp.MustCompile(`^[a-zA-Z0-9]([a-zA-Z0-9-]{0,61}[a-zA-Z0-9])?$`)
)

// ParseUserData reads user data as install.conf lines (KEY=value; values bare, in double quotes
// or in single quotes). gzip is unpacked. cloud-init formats are refused by name.
func ParseUserData(b []byte) (map[string]string, error) {
	if len(b) >= 2 && b[0] == 0x1f && b[1] == 0x8b {
		zr, err := gzip.NewReader(bytes.NewReader(b))
		if err != nil {
			return nil, fmt.Errorf("user data: gzip: %w", err)
		}
		if b, err = io.ReadAll(io.LimitReader(zr, MaxUserData+1)); err != nil {
			return nil, fmt.Errorf("user data: gzip: %w", err)
		}
	}
	if len(b) > MaxUserData {
		return nil, fmt.Errorf("user data is over %d KiB", MaxUserData>>10)
	}
	text := strings.TrimLeft(string(b), " \t\r\n")
	for _, p := range []string{"#cloud-config", "#cloud-boothook", "#include", "#!", "Content-Type:", "MIME-Version:"} {
		if strings.HasPrefix(text, p) {
			return nil, fmt.Errorf("user data in cloud-init's %q format is not supported: give install.conf lines (KEY=value, ADR-0172)", p)
		}
	}
	out := map[string]string{}
	for n, line := range strings.Split(text, "\n") {
		line = strings.TrimSpace(strings.TrimSuffix(line, "\r"))
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		k, v, ok := strings.Cut(line, "=")
		if !ok || !reKey.MatchString(k) {
			return nil, fmt.Errorf("user data line %d: not KEY=value", n+1)
		}
		val, err := unquote(v)
		if err != nil {
			return nil, fmt.Errorf("user data line %d: %v", n+1, err)
		}
		if strings.ContainsFunc(val, func(r rune) bool { return r < 0x20 || r == 0x7f }) {
			return nil, fmt.Errorf("user data line %d: control character in the value", n+1)
		}
		out[k] = val
	}
	return out, nil
}

func unquote(v string) (string, error) {
	v = strings.TrimSpace(v)
	switch {
	case strings.HasPrefix(v, `'`):
		end := strings.Index(v[1:], `'`)
		if end < 0 {
			return "", errors.New("unterminated single quote")
		}
		return v[1 : 1+end], rest(v[2+end:])
	case strings.HasPrefix(v, `"`):
		var b strings.Builder
		for i := 1; i < len(v); i++ {
			switch c := v[i]; {
			case c == '\\' && i+1 < len(v):
				i++
				b.WriteByte(v[i])
			case c == '"':
				return b.String(), rest(v[i+1:])
			default:
				b.WriteByte(c)
			}
		}
		return "", errors.New("unterminated double quote")
	}
	if strings.ContainsAny(v, "`$;&|<>(){}'\"\\ \t") {
		return "", errors.New("quote a value with spaces or shell characters")
	}
	return v, nil
}

func rest(s string) error {
	if s = strings.TrimSpace(s); s != "" && !strings.HasPrefix(s, "#") {
		return errors.New("text after the closing quote")
	}
	return nil
}

// Answers derives install.conf's keys from the metadata and the machine's ports; the user data's
// keys win over derived ones.
func Answers(m Meta, ports []Port) (map[string]string, error) {
	user, err := ParseUserData(m.UserData)
	if err != nil {
		return nil, err
	}
	a := map[string]string{}
	if len(m.NICs) > 0 {
		if err := cloudPorts(a, m.NICs, ports); err != nil {
			return nil, err
		}
	} else {
		if err := seedPorts(a, ports); err != nil {
			return nil, err
		}
	}
	if h := hostname(m.Hostname); h != "" {
		a["HOSTNAME_FW"] = h
	}
	if len(m.NTP) > 0 {
		a["NTP_SERVERS"] = strings.Join(m.NTP, " ")
	}
	for k, v := range user {
		a[k] = v
	}
	if a["ADMIN_PASSWORD"] == "" {
		if len(m.InstanceID) < MinPassword {
			return nil, fmt.Errorf("the instance ID %q is shorter than %d characters: set ADMIN_PASSWORD in the user data", m.InstanceID, MinPassword)
		}
		a["ADMIN_PASSWORD"] = m.InstanceID
	}
	if len(a["ADMIN_PASSWORD"]) < MinPassword {
		return nil, fmt.Errorf("ADMIN_PASSWORD has fewer than %d characters", MinPassword)
	}
	return a, nil
}

// cloudPorts: device 0 management (DHCP), 1 WAN, 2 LAN, 3 DMZ, matched to PCI by MAC.
func cloudPorts(a map[string]string, nics []NIC, ports []Port) error {
	sort.Slice(nics, func(i, j int) bool { return nics[i].Index < nics[j].Index })
	if len(nics) < 3 {
		return fmt.Errorf("the instance has %d network interface(s); 3 are needed (management, WAN, LAN), each in its own subnet", len(nics))
	}
	byMAC := map[string]string{}
	for _, p := range ports {
		byMAC[strings.ToLower(p.MAC)] = p.PCI
	}
	roles := []string{"MGMT", "WAN", "LAN", "DMZ"}
	for i, n := range nics {
		if i == len(roles) {
			break
		}
		pci := byMAC[strings.ToLower(n.MAC)]
		if pci == "" {
			return fmt.Errorf("network interface %d (%s) is not an Ethernet port on PCI here", n.Index, n.MAC)
		}
		r := roles[i]
		a[r+"_PCI"] = pci
		if r == "MGMT" {
			a["MGMT_ADDRESS"] = "dhcp"
			continue
		}
		if !n.Address.IsValid() || !n.Address.Addr().Is4() {
			return fmt.Errorf("network interface %d (%s) has no private IPv4 address in the metadata", n.Index, n.MAC)
		}
		a[r+"_ADDRESS"] = n.Address.String()
		if r == "WAN" {
			if !n.Gateway.IsValid() {
				return fmt.Errorf("network interface %d (%s): no router for its subnet", n.Index, n.MAC)
			}
			a["WAN_GATEWAY"] = n.Gateway.String()
		}
	}
	return nil
}

// seedPorts: the default roles in PCI order (as gencore-firstboot without answers).
func seedPorts(a map[string]string, ports []Port) error {
	if len(ports) < 3 {
		return fmt.Errorf("found %d Ethernet port(s); 3 are needed (management, WAN, LAN)", len(ports))
	}
	a["MGMT_PCI"], a["MGMT_ADDRESS"] = ports[0].PCI, "dhcp"
	a["WAN_PCI"], a["WAN_ADDRESS"] = ports[1].PCI, "dhcp"
	a["LAN_PCI"], a["LAN_ADDRESS"] = ports[2].PCI, "192.168.1.1/24"
	if len(ports) > 3 {
		a["DMZ_PCI"], a["DMZ_ADDRESS"] = ports[3].PCI, "10.20.0.1/24"
	}
	return nil
}

// hostname makes the metadata's host name a valid single label, or "".
func hostname(h string) string {
	h, _, _ = strings.Cut(strings.TrimSpace(h), ".")
	h = strings.ToLower(h)
	h = strings.Map(func(r rune) rune {
		if r >= 'a' && r <= 'z' || r >= '0' && r <= '9' || r == '-' {
			return r
		}
		return '-'
	}, h)
	if len(h) > 63 {
		h = h[:63]
	}
	h = strings.Trim(h, "-")
	if !reHostname.MatchString(h) {
		return ""
	}
	return h
}

// Write renders answers as install.conf lines, each value in single quotes (first boot sources
// the file with the shell).
func Write(w io.Writer, kind Kind, a map[string]string) error {
	keys := make([]string, 0, len(a))
	for k := range a {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	var b strings.Builder
	fmt.Fprintf(&b, "# First boot's answers from %s (gencore-agent cloud-answers, ADR-0172).\n", kind)
	for _, k := range keys {
		if !reKey.MatchString(k) {
			return fmt.Errorf("bad key %q", k)
		}
		fmt.Fprintf(&b, "%s='%s'\n", k, strings.ReplaceAll(a[k], `'`, `'\''`))
	}
	_, err := io.WriteString(w, b.String())
	return err
}

// Ports lists the Ethernet ports on PCI under root (/sys/class/net), in PCI address order, as
// gencore-firstboot does: a virtio NIC's PCI function is its device's parent.
func Ports(root string) ([]Port, error) {
	nets, err := filepath.Glob(filepath.Join(root, "sys/class/net/*"))
	if err != nil {
		return nil, err
	}
	var out []Port
	for _, n := range nets {
		if t, _ := os.ReadFile(filepath.Join(n, "type")); strings.TrimSpace(string(t)) != "1" {
			continue
		}
		dev, err := filepath.EvalSymlinks(filepath.Join(n, "device"))
		if err != nil {
			continue
		}
		if subsystem(dev) == "virtio" {
			dev = filepath.Dir(dev)
		}
		if subsystem(dev) != "pci" {
			continue
		}
		mac, _ := os.ReadFile(filepath.Join(n, "address"))
		out = append(out, Port{PCI: filepath.Base(dev), MAC: strings.TrimSpace(string(mac))})
	}
	sort.Slice(out, func(i, j int) bool { return out[i].PCI < out[j].PCI })
	return out, nil
}

func subsystem(dev string) string {
	s, err := filepath.EvalSymlinks(filepath.Join(dev, "subsystem"))
	if err != nil {
		return ""
	}
	return filepath.Base(s)
}
