package render

import (
	"fmt"
	"net/netip"
	"regexp"
	"strings"
)

// Token whitelists for line-based engine configs (FRR, Unbound). Every operator-supplied value
// that reaches such a file passes one of these checks; anything else is a render error. The
// appconfig validator already enforces most shapes, so a failure here means a validator gap.
var (
	reName     = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9_.-]{0,62}$`)
	reHostname = regexp.MustCompile(`^[A-Za-z0-9]([A-Za-z0-9-]{0,61}[A-Za-z0-9])?$`)
	reDNSName  = regexp.MustCompile(`^([A-Za-z0-9_]([A-Za-z0-9_-]{0,61}[A-Za-z0-9])?\.)*[A-Za-z0-9_]([A-Za-z0-9_-]{0,61}[A-Za-z0-9])?\.?$`)
	rePassword = regexp.MustCompile(`^[!-~]{1,80}$`) // printable ASCII, no space
	reURL      = regexp.MustCompile(`^https?://[A-Za-z0-9.-]+(:[0-9]{1,5})?(/[A-Za-z0-9._~%!$&'()*+,;=:@/-]*)?(\?[A-Za-z0-9._~%!$&'()*+,;=:@/?-]*)?$`)
)

func tokName(kind, v string) (string, error) {
	if !reName.MatchString(v) {
		return "", fmt.Errorf("%s %q is not a valid identifier", kind, v)
	}
	return v, nil
}

func tokHostname(v string) (string, error) {
	if !reHostname.MatchString(v) {
		return "", fmt.Errorf("hostname %q is not valid", v)
	}
	return v, nil
}

func tokDNSName(v string) (string, error) {
	if len(v) > 253 || !reDNSName.MatchString(v) {
		return "", fmt.Errorf("DNS name %q is not valid", v)
	}
	return v, nil
}

func tokAddr(v string) (netip.Addr, error) {
	a, err := netip.ParseAddr(v)
	if err != nil {
		return netip.Addr{}, fmt.Errorf("address %q is not valid", v)
	}
	return a, nil
}

func tokPrefix(v string) (netip.Prefix, error) {
	p, err := netip.ParsePrefix(v)
	if err != nil {
		return netip.Prefix{}, fmt.Errorf("prefix %q is not valid", v)
	}
	return p.Masked(), nil
}

func tokPassword(v string) (string, error) {
	if !rePassword.MatchString(v) {
		return "", fmt.Errorf("password must be 1-80 printable ASCII characters without spaces")
	}
	return v, nil
}

func tokURL(v string) (string, error) {
	if len(v) > 2048 || !reURL.MatchString(v) {
		return "", fmt.Errorf("URL %q is not allowed (http/https, no spaces or quotes)", v)
	}
	return v, nil
}

// sanitizeText makes free text (descriptions) safe for a single config line: control
// characters, quotes and comment markers become spaces; length is bounded.
func sanitizeText(v string, max int) string {
	var b strings.Builder
	for _, r := range v {
		switch {
		case r < 0x20 || r == 0x7f, r == '"', r == '\\', r == '!', r == '#', r == ';':
			b.WriteByte(' ')
		case r > 0x7e:
			b.WriteByte('?')
		default:
			b.WriteRune(r)
		}
	}
	s := strings.Join(strings.Fields(b.String()), " ")
	if len(s) > max {
		s = s[:max]
	}
	return s
}
