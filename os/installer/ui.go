package main

import (
	"bufio"
	"errors"
	"fmt"
	"io"
	"sort"
	"strconv"
	"strings"
)

// UI asks questions on a line console: the same on VGA, serial lines and BMC consoles.
type UI struct {
	In  *bufio.Reader
	Out io.Writer
	// Secret reads a line without echo (the terminal's); nil reads it like any line (tests).
	Secret func() (string, error)
}

// ErrAborted: the operator ended the dialogue (end of input).
var ErrAborted = errors.New("installation cancelled")

func (u *UI) line() (string, error) {
	s, err := u.In.ReadString('\n')
	if err != nil && (s == "" || err != io.EOF) {
		return "", ErrAborted
	}
	return strings.TrimSpace(s), nil
}

func (u *UI) printf(format string, a ...any) { fmt.Fprintf(u.Out, format, a...) }

// Ask asks for a value, offering def (taken on an empty answer), until check accepts it.
func (u *UI) Ask(q, def string, check func(string) error) (string, error) {
	for {
		if def != "" {
			u.printf("%s [%s]: ", q, def)
		} else {
			u.printf("%s: ", q)
		}
		v, err := u.line()
		if err != nil {
			return "", err
		}
		if v == "" {
			v = def
		}
		if check != nil {
			if err := check(v); err != nil {
				u.printf("  %v\n", err)
				continue
			}
		}
		return v, nil
	}
}

// Choose lists options numbered from 1 and returns the index chosen (def when empty).
func (u *UI) Choose(q string, options []string, def int) (int, error) {
	u.printf("%s\n", q)
	for i, o := range options {
		u.printf("  %d) %s\n", i+1, o)
	}
	v, err := u.Ask("Number", strconv.Itoa(def+1), func(s string) error {
		n, err := strconv.Atoi(s)
		if err != nil || n < 1 || n > len(options) {
			return fmt.Errorf("choose 1 to %d", len(options))
		}
		return nil
	})
	if err != nil {
		return 0, err
	}
	n, _ := strconv.Atoi(v)
	return n - 1, nil
}

// Password asks for the admin password twice, without echo. Empty is allowed: the web UI then
// asks for it on the first visit (ADR-0063 §4).
func (u *UI) Password() (string, error) {
	read := u.Secret
	if read == nil {
		read = u.line
	}
	for {
		u.printf("Admin password for the web UI (%d+ characters; empty: set it in the web UI): ", MinPassword)
		p, err := read()
		u.printf("\n")
		if err != nil {
			return "", err
		}
		if p == "" {
			return "", nil
		}
		if len(p) < MinPassword {
			u.printf("  %d characters or more, please\n", MinPassword)
			continue
		}
		u.printf("Again: ")
		again, err := read()
		u.printf("\n")
		if err != nil {
			return "", err
		}
		if again != p {
			u.printf("  the two passwords differ\n")
			continue
		}
		return p, nil
	}
}

// Dialogue asks everything the installation needs; defaults come from a (ADR-0063's roles).
func (u *UI) Dialogue(a *Answers, disks []Disk, ports []Port) error {
	opts := make([]string, len(disks))
	for i, d := range disks {
		rm := ""
		if d.Removable {
			rm = ", removable"
		}
		opts[i] = fmt.Sprintf("%-10s %8s  %s%s", d.Path, HumanBytes(d.Bytes), d.Model, rm)
	}
	i, err := u.Choose("Disk to install GencoreOS on (ALL DATA ON IT IS ERASED):", opts, 0)
	if err != nil {
		return err
	}
	a.Disk = disks[i].Path

	if a.Hostname, err = u.Ask("Host name", a.Hostname, func(s string) error {
		if !reHostname.MatchString(s) {
			return errors.New("letters, digits and hyphens, up to 63")
		}
		return nil
	}); err != nil {
		return err
	}

	portOpts := make([]string, len(ports))
	idx := map[string]int{}
	for i, p := range ports {
		portOpts[i] = fmt.Sprintf("%s  %s %s (NUMA %d)", p.PCI, p.VendorName(), p.Device, p.NUMA)
		idx[p.PCI] = i
	}
	pick := func(role, cur string, taken ...string) (string, error) {
		for {
			n, err := u.Choose(role+" port:", portOpts, idx[cur])
			if err != nil {
				return "", err
			}
			pci := ports[n].PCI
			if contains(taken, pci) {
				u.printf("  %s already has a role\n", pci)
				continue
			}
			return pci, nil
		}
	}
	u.printf("\nPorts, in PCI order. The management port stays with Linux (web UI, SSH); WAN and LAN go to the data plane.\n")
	if a.MgmtPCI, err = pick("Management", a.MgmtPCI); err != nil {
		return err
	}
	if a.MgmtAddress, err = u.Ask("Management address (dhcp, or address/prefix)", a.MgmtAddress, func(s string) error { return AddressError(s, true) }); err != nil {
		return err
	}
	a.MgmtGateway = ""
	if a.MgmtAddress != "dhcp" {
		addr := a.MgmtAddress
		if a.MgmtGateway, err = u.Ask("Management gateway (empty: none)", "", func(s string) error { return GatewayError(s, addr) }); err != nil {
			return err
		}
	}
	if a.WANPCI, err = pick("WAN", a.WANPCI, a.MgmtPCI); err != nil {
		return err
	}
	if a.WANAddress, err = u.Ask("WAN address (dhcp, or address/prefix as the ISP gave it)", a.WANAddress, func(s string) error { return AddressError(s, true) }); err != nil {
		return err
	}
	a.WANGateway = ""
	if a.WANAddress != "dhcp" {
		addr := a.WANAddress
		if a.WANGateway, err = u.Ask("WAN gateway (the ISP's router)", "", func(s string) error {
			if s == "" {
				return errors.New("a static WAN address needs the ISP's gateway")
			}
			return GatewayError(s, addr)
		}); err != nil {
			return err
		}
	}
	if a.LANPCI, err = pick("LAN", a.LANPCI, a.MgmtPCI, a.WANPCI); err != nil {
		return err
	}
	if a.LANAddress, err = u.Ask("LAN address of the firewall (address/prefix)", a.LANAddress, func(s string) error { return AddressError(s, false) }); err != nil {
		return err
	}
	dns, err := u.Ask("DNS servers the firewall uses", strings.Join(a.DNS, " "), dnsError)
	if err != nil {
		return err
	}
	a.DNS = strings.Fields(dns)
	u.printf("\n")
	a.Password, err = u.Password()
	return err
}

// Summary describes what will be written.
func (a *Answers) Summary() string {
	var b strings.Builder
	fmt.Fprintf(&b, "  disk        %s (erased)\n", a.Disk)
	fmt.Fprintf(&b, "  host name   %s\n", a.Hostname)
	gw := func(g string) string {
		if g == "" {
			return ""
		}
		return " via " + g
	}
	fmt.Fprintf(&b, "  management  %s  %s%s\n", a.MgmtPCI, a.MgmtAddress, gw(a.MgmtGateway))
	fmt.Fprintf(&b, "  WAN         %s  %s%s\n", a.WANPCI, a.WANAddress, gw(a.WANGateway))
	fmt.Fprintf(&b, "  LAN         %s  %s\n", a.LANPCI, a.LANAddress)
	if a.DMZPCI != "" {
		fmt.Fprintf(&b, "  DMZ         %s  %s\n", a.DMZPCI, a.DMZAddress)
	}
	fmt.Fprintf(&b, "  DNS         %s\n", strings.Join(a.DNS, " "))
	pw := "set"
	if a.Password == "" {
		pw = "not set: the web UI asks for it"
	}
	fmt.Fprintf(&b, "  password    %s\n", pw)
	if len(a.Extra) > 0 {
		keys := make([]string, 0, len(a.Extra))
		for k := range a.Extra {
			keys = append(keys, k)
		}
		sort.Strings(keys)
		fmt.Fprintf(&b, "  also        %s (for first boot)\n", strings.Join(keys, " "))
	}
	return b.String()
}

// Confirm asks the operator to type erase.
func (u *UI) Confirm(a *Answers) (bool, error) {
	u.printf("\nGencoreOS will be installed with:\n%s\nEverything on %s is erased. Type erase to continue, anything else to cancel: ", a.Summary(), a.Disk)
	v, err := u.line()
	if err != nil {
		return false, err
	}
	return v == "erase", nil
}

func contains(xs []string, s string) bool {
	for _, x := range xs {
		if x == s {
			return true
		}
	}
	return false
}
