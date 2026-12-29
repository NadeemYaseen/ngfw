package tlsproxy

import (
	"net/http"
	"net/netip"
	"strings"
)

// WebPolicy is the proxy's policy from security.tls_inspection (ADR-0181 §2). A connection is
// passed through when it names no server, when its name is a bypass domain or one of its
// subdomains, or when the name is in a bypass category; anything else is decrypted. Requests
// are allowed and recorded: blocking by category stays with gdpi, which sees the same names
// (SNI and DNS); the proxy adds the full URL.
type WebPolicy struct {
	// Domains are never decrypted, with their subdomains (lower case, no trailing dot).
	Domains []string
	// Categories are never decrypted.
	Categories map[string]bool
	// Lookup returns a host's web categories (nil: none known).
	Lookup func(host string) []string
}

// Connection implements Policy.
func (p *WebPolicy) Connection(_, _ netip.AddrPort, h *Hello) Decision {
	name := strings.TrimSuffix(strings.ToLower(h.ServerName), ".")
	if name == "" {
		// Without a name the client checks the certificate against an address, which a minted
		// certificate cannot match for most clients: passed through.
		return Decision{Action: Bypass, Reason: "no server name"}
	}
	for _, d := range p.Domains {
		if name == d || strings.HasSuffix(name, "."+d) {
			return Decision{Action: Bypass, Reason: "bypass domain " + d}
		}
	}
	if p.Lookup != nil {
		for _, c := range p.Lookup(name) {
			if p.Categories[c] {
				return Decision{Action: Bypass, Reason: "bypass category", Category: c}
			}
		}
	}
	return Decision{Action: Decrypt}
}

// Request implements Policy.
func (p *WebPolicy) Request(netip.AddrPort, *http.Request) Decision {
	return Decision{Action: Allow}
}
