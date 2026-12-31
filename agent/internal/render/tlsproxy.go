package render

import (
	"context"
	"encoding/json"
	"fmt"
	"slices"
	"strings"

	"github.com/gencore/ngfw/pkg/appconfig"
)

// TLSProxy runs the TLS inspection proxy (gencore-tlsproxy.service, ADR-0181): an
// unprivileged process in the data-plane namespace that receives what VPP steers into its TAP
// (redirected by DPFilter) and asks the agent over a local socket. It runs while
// security.tls_inspection is enabled with sources.
type TLSProxy struct {
	// CA returns the inspection CA (certificate and key, PEM), made and kept by the agent.
	CA func() (cert, key string, err error)
	// Listen is the proxy's address on its TAP (vpprender.TLSHostAddr, TLSProxyPort); Listen6
	// its IPv6 one (vpprender.TLSHostAddr6, ADR-0181 addendum 2026-12-31; "": IPv4 only).
	Listen, Listen6 string
	// IDSCopy reports whether Suricata's capture takes the decrypted copy (Suricata.TakesTLSCopy;
	// nil: no copy, ADR-0182).
	IDSCopy func() bool
}

// TLS inspection proxy files and paths.
const (
	TLSProxyDir        = "/etc/gencore/tlsproxy"
	TLSProxyConfigPath = TLSProxyDir + "/tlsproxy.json"
	// TLSProxySocket is the agent's socket the proxy asks (group gencore-tlsproxy).
	TLSProxySocket = "/run/gencore/tlsproxy/agent.sock"
)

// TLSProxyConfig is the proxy process's file. The CA comes as two credentials beside it.
type TLSProxyConfig struct {
	Listen string `json:"listen"`
	// Listen6 is the IPv6 address; the proxy serves it beside Listen once it exists.
	Listen6 string `json:"listen6,omitempty"`
	Socket  string `json:"socket"`
	// BypassDomains and BypassCategories are never decrypted.
	BypassDomains    []string `json:"bypass_domains,omitempty"`
	BypassCategories []string `json:"bypass_categories,omitempty"`
	// LogURLs records each decrypted request's full URL; otherwise only the host.
	LogURLs bool `json:"log_urls"`
	// IDSCopy is where the decrypted copy goes (TLSCopyAddr), for clients in IDSSources
	// (TLSCopySources; ADR-0182). Empty: no copy.
	IDSCopy    string   `json:"ids_copy,omitempty"`
	IDSSources []string `json:"ids_sources,omitempty"`
}

func (TLSProxy) Name() string    { return "tlsproxy" }
func (TLSProxy) Owns() []Owned   { return []Owned{{Path: TLSProxyDir + "/"}} }
func (TLSProxy) Unit() string    { return "gencore-tlsproxy.service" }
func (TLSProxy) Section() string { return "/security/tls_inspection" }

// TLSInspecting reports whether the configuration inspects TLS: enabled, with sources, and
// DPI on (validation refuses the other cases; the renderers check alike).
func TLSInspecting(cfg *appconfig.Config) bool {
	if cfg == nil {
		return false
	}
	t := cfg.Security.TLSInspection
	return t.Enabled && len(t.Sources) > 0 && !cfg.Security.DPI.Disabled
}

func (e TLSProxy) Render(c *Context) (*Output, error) {
	if !TLSInspecting(c.Config) {
		return &Output{}, nil
	}
	if e.CA == nil || e.Listen == "" {
		return nil, fmt.Errorf("tlsproxy: no CA source or listen address")
	}
	cert, key, err := e.CA()
	if err != nil {
		return nil, fmt.Errorf("tlsproxy: inspection CA: %w", err)
	}
	t := c.Config.Security.TLSInspection
	pc := TLSProxyConfig{Listen: e.Listen, Listen6: e.Listen6, Socket: TLSProxySocket, BypassCategories: t.TLSBypassCategories(), LogURLs: t.LogURLs}
	for _, d := range t.BypassDomains {
		pc.BypassDomains = append(pc.BypassDomains, strings.TrimSuffix(strings.ToLower(d), "."))
	}
	slices.Sort(pc.BypassDomains)
	pc.BypassDomains = slices.Compact(pc.BypassDomains)
	if e.IDSCopy != nil && e.IDSCopy() {
		if pc.IDSSources = TLSCopySources(c); len(pc.IDSSources) > 0 {
			pc.IDSCopy = TLSCopyAddr
		}
	}
	b, err := json.MarshalIndent(pc, "", "  ")
	if err != nil {
		return nil, err
	}
	return &Output{Enabled: true, Files: []File{
		{Path: TLSProxyConfigPath, Content: append(b, '\n'), Mode: 0o644},
		{Path: TLSProxyDir + "/ca.pem", Content: []byte(cert), Mode: 0o644},
		{Path: TLSProxyDir + "/ca.key", Content: []byte(key), Mode: 0o600},
	}}, nil
}

// Validate has nothing to run: Render wrote the file from checked values and the agent's CA.
func (TLSProxy) Validate(context.Context, Runner, string, *Output) error { return nil }
