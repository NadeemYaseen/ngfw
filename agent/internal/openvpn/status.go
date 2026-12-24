package openvpn

import (
	"net/netip"
	"strconv"
	"strings"
	"time"
)

// Client is one connected client from the status.
type Client struct {
	CID uint64 `json:"cid"`
	// User is the name the agent admitted (username-as-common-name).
	User     string         `json:"user"`
	Real     netip.AddrPort `json:"real"`
	Virtual  netip.Addr     `json:"virtual,omitzero"`
	BytesIn  uint64         `json:"bytes_in"`
	BytesOut uint64         `json:"bytes_out"`
	Since    time.Time      `json:"since"`
	Cipher   string         `json:"cipher,omitempty"`
}

// parseStatus reads the CLIENT_LIST rows of "status 3", by the columns its HEADER names (the
// set has grown between OpenVPN releases).
func parseStatus(lines []string) []Client {
	col := map[string]int{}
	var out []Client
	for _, l := range lines {
		f := strings.Split(l, "\t")
		switch {
		case len(f) > 2 && f[0] == "HEADER" && f[1] == "CLIENT_LIST":
			for i, name := range f[2:] {
				col[name] = i + 1
			}
		case len(f) > 1 && f[0] == "CLIENT_LIST" && len(col) > 0:
			get := func(name string) string {
				if i, ok := col[name]; ok && i < len(f) {
					return f[i]
				}
				return ""
			}
			c := Client{User: get("Common Name"), Cipher: get("Data Channel Cipher")}
			if u := get("Username"); u != "" && u != "UNDEF" {
				c.User = u
			}
			c.CID, _ = strconv.ParseUint(get("Client ID"), 10, 64)
			c.Real = parseReal(get("Real Address"))
			c.Virtual, _ = netip.ParseAddr(get("Virtual Address"))
			c.BytesIn, _ = strconv.ParseUint(get("Bytes Received"), 10, 64)
			c.BytesOut, _ = strconv.ParseUint(get("Bytes Sent"), 10, 64)
			if t, err := strconv.ParseInt(get("Connected Since (time_t)"), 10, 64); err == nil {
				c.Since = time.Unix(t, 0).UTC()
			}
			if c.User == "" || c.User == "UNDEF" {
				continue
			}
			out = append(out, c)
		}
	}
	return out
}

// parseReal reads OpenVPN's real address: "udp4:198.51.100.7:51820", "203.0.113.9:443" or
// "[AF_INET6]2001:db8::1:1194" style forms.
func parseReal(s string) netip.AddrPort {
	if strings.HasPrefix(s, "udp") || strings.HasPrefix(s, "tcp") {
		if _, after, ok := strings.Cut(s, ":"); ok {
			s = after
		}
	}
	if ap, err := netip.ParseAddrPort(s); err == nil {
		return netip.AddrPortFrom(ap.Addr().Unmap(), ap.Port())
	}
	// An IPv6 address without brackets: the port is after the last colon.
	if i := strings.LastIndex(s, ":"); i > 0 {
		a, err1 := netip.ParseAddr(s[:i])
		p, err2 := strconv.ParseUint(s[i+1:], 10, 16)
		if err1 == nil && err2 == nil {
			return netip.AddrPortFrom(a.Unmap(), uint16(p))
		}
	}
	return netip.AddrPort{}
}
