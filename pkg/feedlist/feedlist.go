// Package feedlist parses and normalises threat-intelligence IP lists (ENG-05, ADR-0088). The
// appliance (agent/internal/threatfeed, the update installer) and the publisher of the signed
// feeds (gencore-release feeds) use the same rules, so what is signed is what appliances accept.
package feedlist

import (
	"bufio"
	"bytes"
	"errors"
	"fmt"
	"net/netip"
	"slices"
	"strings"
)

// Limits of one feed (ADR-0088 §2).
const (
	MaxBytes    = 16 << 20
	MaxNetworks = 200_000
)

// Shortest prefixes a feed may hold: a list that would match a large part of the Internet is
// malformed, not threat intelligence (ADR-0088 §5).
const (
	minBits4 = 8
	minBits6 = 16
)

// torDNSEL are the keywords of a TorDNSEL exit list ("@type tordnsel 1.0").
var torDNSEL = map[string]bool{"@type": true, "Downloaded": true, "ExitNode": true, "Published": true, "LastStatus": true, "ExitAddress": true}

// ErrEmpty: the list has lines, and none is an address or network (an HTML error page).
var ErrEmpty = errors.New("the list has no address or network")

// Parse reads a plain-text list: per line, the first field (split at whitespace, ',' or ';') is
// an IPv4/IPv6 address or CIDR; comment lines (#, ;, //) and blank lines are skipped. It also
// reads the Tor Project's TorDNSEL exit lists (CollecTor's exit-lists, CC0): the address of each
// "ExitAddress <ip> <time>" line, the format's other lines skipped (ENG-05). It
// refuses a list without a valid line, with more bad lines than good ones, with a network
// shorter than /8 (IPv4) or /16 (IPv6), or with more than MaxNetworks entries. The result is
// masked, sorted and merged (adjacent and contained networks folded).
func Parse(body []byte) ([]netip.Prefix, error) {
	if len(body) > MaxBytes {
		return nil, fmt.Errorf("the list is larger than %d MiB", MaxBytes>>20)
	}
	var out []netip.Prefix
	bad, firstBad := 0, ""
	sc := bufio.NewScanner(bytes.NewReader(body))
	sc.Buffer(make([]byte, 0, 64*1024), 1<<20)
	for sc.Scan() {
		line := strings.TrimSpace(sc.Text())
		if line == "" || line[0] == '#' || line[0] == ';' || strings.HasPrefix(line, "//") {
			continue
		}
		if k, rest, ok := strings.Cut(line, " "); ok && torDNSEL[k] {
			if k != "ExitAddress" {
				continue
			}
			line = strings.TrimSpace(rest)
		}
		field := line
		if i := strings.IndexAny(line, " \t,;"); i >= 0 {
			field = line[:i]
		}
		p, err := parsePrefix(field)
		if err != nil {
			bad++
			if firstBad == "" {
				firstBad = field
			}
			continue
		}
		if (p.Addr().Is4() && p.Bits() < minBits4) || (p.Addr().Is6() && p.Bits() < minBits6) {
			return nil, fmt.Errorf("the list holds %s, wider than a feed may block", p)
		}
		out = append(out, p)
		if len(out) > MaxNetworks {
			return nil, fmt.Errorf("the list has more than %d networks", MaxNetworks)
		}
	}
	if err := sc.Err(); err != nil {
		return nil, err
	}
	if len(out) == 0 {
		if bad > 0 {
			return nil, fmt.Errorf("%w (first line not understood: %q)", ErrEmpty, firstBad)
		}
		// Only comments: a feed with nothing active now (abuse.ch writes "# END 0 entries").
		return []netip.Prefix{}, nil
	}
	if bad > len(out) {
		return nil, fmt.Errorf("%d lines are not addresses, more than the %d that are (first: %q)", bad, len(out), firstBad)
	}
	return Merge(out), nil
}

func parsePrefix(s string) (netip.Prefix, error) {
	if strings.Contains(s, "/") {
		p, err := netip.ParsePrefix(s)
		if err != nil {
			return netip.Prefix{}, err
		}
		return netip.PrefixFrom(p.Addr().Unmap(), min(p.Bits(), p.Addr().Unmap().BitLen())).Masked(), nil
	}
	a, err := netip.ParseAddr(s)
	if err != nil {
		return netip.Prefix{}, err
	}
	a = a.Unmap().WithZone("")
	return netip.PrefixFrom(a, a.BitLen()), nil
}

// Merge sorts networks, drops those inside another, and folds sibling pairs into their parent.
func Merge(in []netip.Prefix) []netip.Prefix {
	ps := slices.Clone(in)
	for {
		slices.SortFunc(ps, func(a, b netip.Prefix) int {
			if c := a.Addr().Compare(b.Addr()); c != 0 {
				return c
			}
			return a.Bits() - b.Bits()
		})
		out := ps[:0:0]
		for _, p := range ps {
			if n := len(out); n > 0 && out[n-1].Overlaps(p) && out[n-1].Bits() <= p.Bits() {
				continue // inside the previous one
			}
			out = append(out, p)
		}
		merged := false
		res := out[:0:0]
		for i := 0; i < len(out); i++ {
			if i+1 < len(out) && siblings(out[i], out[i+1]) {
				parent, _ := out[i].Addr().Prefix(out[i].Bits() - 1)
				res = append(res, parent)
				i++
				merged = true
				continue
			}
			res = append(res, out[i])
		}
		ps = res
		if !merged {
			return ps
		}
	}
}

func siblings(a, b netip.Prefix) bool {
	if a.Bits() != b.Bits() || a.Bits() == 0 || a.Addr().Is4() != b.Addr().Is4() {
		return false
	}
	pa, _ := a.Addr().Prefix(a.Bits() - 1)
	pb, _ := b.Addr().Prefix(b.Bits() - 1)
	return pa == pb && a != b
}

// Format writes networks one per line, the cache's and the update repository's format.
func Format(ps []netip.Prefix) []byte {
	var b bytes.Buffer
	for _, p := range ps {
		b.WriteString(p.String())
		b.WriteByte('\n')
	}
	return b.Bytes()
}
