package render

import (
	"context"
	"encoding/json"
	"net/netip"
	"slices"
)

// Portal runs the captive portal (gencore-portal.service, ADR-0112 §4): an unprivileged
// process in the data-plane namespace that serves the login page on TCP 80 of the controlled
// zones' interface addresses and asks the agent over a local socket. It runs while
// identity.access_control is configured.
type Portal struct{}

// Captive-portal files and paths.
const (
	PortalConfigPath = "/etc/gencore/portal.json"
	// PortalSocket is the agent's socket the portal asks (group gencore-portal).
	PortalSocket = "/run/gencore/portal/agent.sock"
)

// PortalConfig is the portal process's file: where to listen and whom to ask. It holds no
// secret; the page texts come from the agent with each answer.
type PortalConfig struct {
	Listen []string `json:"listen"`
	Socket string   `json:"socket"`
}

// PortalNetwork is one controlled network: the interface, the appliance's address on it (the
// portal's), and the clients' network.
type PortalNetwork struct {
	Interface string
	Address   netip.Addr
	Network   netip.Prefix
}

// CaptiveProbeNames are the host names operating systems probe over plain HTTP to detect a
// captive portal; the resolver answers them with the portal's address in controlled
// networks (ADR-0112 §5). Only names that serve nothing but the probe: answering a real site
// (www.apple.com) would break it for authorized clients. dns.msftncsi.com is not among them:
// Windows checks its answer.
var CaptiveProbeNames = []string{
	"connectivitycheck.gstatic.com", "connectivitycheck.android.com", "clients3.google.com", // Android, ChromeOS
	"captive.apple.com",                                                       // Apple
	"www.msftconnecttest.com", "www.msftncsi.com", "ipv6.msftconnecttest.com", // Windows
	"detectportal.firefox.com",                     // Firefox
	"nmcheck.gnome.org", "network-test.debian.org", // GNOME, Debian NetworkManager
	"networkcheck.kde.org", // KDE
}

func (Portal) Name() string  { return "portal" }
func (Portal) Owns() []Owned { return []Owned{{Path: PortalConfigPath}} }

func (Portal) Unit() string    { return "gencore-portal.service" }
func (Portal) Section() string { return "/identity/access_control" }

// PortalPlan returns the controlled networks: every address of the controlled zones'
// interfaces (ADR-0112 §1).
func PortalPlan(c *Context) []PortalNetwork {
	cfg := c.Config
	if cfg == nil || cfg.Identity == nil || cfg.Identity.AccessControl == nil || cfg.Policy == nil {
		return nil
	}
	var out []PortalNetwork
	for _, z := range cfg.Policy.Zones {
		if !slices.Contains(cfg.Identity.AccessControl.Zones, z.Name) {
			continue
		}
		for _, i := range z.Interfaces {
			for _, p := range c.Net.Addresses(i) {
				if p.Addr().IsLinkLocalUnicast() {
					continue
				}
				out = append(out, PortalNetwork{Interface: i, Address: p.Addr(), Network: p.Masked()})
			}
		}
	}
	return out
}

func (Portal) Render(c *Context) (*Output, error) {
	plan := PortalPlan(c)
	if len(plan) == 0 {
		return &Output{}, nil
	}
	pc := PortalConfig{Socket: PortalSocket}
	for _, n := range plan {
		pc.Listen = append(pc.Listen, netip.AddrPortFrom(n.Address, 80).String())
	}
	slices.Sort(pc.Listen)
	pc.Listen = slices.Compact(pc.Listen)
	b, err := json.MarshalIndent(pc, "", "  ")
	if err != nil {
		return nil, err
	}
	return &Output{Enabled: true, Files: []File{{Path: PortalConfigPath, Content: append(b, '\n'), Mode: 0o644}}}, nil
}

// Validate has nothing to run: Render wrote the file from checked values.
func (Portal) Validate(context.Context, Runner, string, *Output) error { return nil }

// Exposures implements Exposer: HTTP on the controlled zones' interfaces.
func (Portal) Exposures(c *Context) []Exposure {
	var ifaces []string
	for _, n := range PortalPlan(c) {
		if !slices.Contains(ifaces, n.Interface) {
			ifaces = append(ifaces, n.Interface)
		}
	}
	if len(ifaces) == 0 {
		return nil
	}
	slices.Sort(ifaces)
	return []Exposure{{Service: "captive-portal", Proto: ProtoTCP, Ports: []uint16{80}, Interfaces: ifaces}}
}
