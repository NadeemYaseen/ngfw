// Package oui names the organisation an IEEE MA-L block (the first three bytes of a MAC
// address) is assigned to, from a snapshot of the IEEE public listing (ADR-0154). IEEE does not
// assert copyright in the listing or restrict its distribution; it asks users to refresh it
// from IEEE, which tools/oui-gen does at each release.
package oui

import (
	"bufio"
	"bytes"
	"compress/gzip"
	_ "embed"
	"net"
	"strconv"
	"strings"
	"sync"
)

// data is "AABBCC\tOrganisation\n" lines, sorted, gzip-compressed; the first line is
// "#date\tYYYY-MM-DD" (when the listing was downloaded).
//
//go:embed ma-l.tsv.gz
var data []byte

var (
	once   sync.Once
	byOUI  map[uint32]string
	listed string
)

func load() {
	byOUI = map[uint32]string{}
	zr, err := gzip.NewReader(bytes.NewReader(data))
	if err != nil {
		return // the embedded table is checked by the tests: nothing is known
	}
	sc := bufio.NewScanner(zr)
	for sc.Scan() {
		k, v, ok := strings.Cut(sc.Text(), "\t")
		if !ok {
			continue
		}
		if k == "#date" {
			listed = v
			continue
		}
		n, err := strconv.ParseUint(k, 16, 32)
		if err != nil || len(k) != 6 {
			continue
		}
		byOUI[uint32(n)] = v
	}
}

// Lookup returns the organisation of a MAC address's block. A locally administered
// (randomized) or group address names no organisation; nor does a block not in the listing.
func Lookup(mac string) (string, bool) {
	hw, err := net.ParseMAC(strings.TrimSpace(mac))
	if err != nil || len(hw) < 3 || hw[0]&0x03 != 0 {
		return "", false
	}
	once.Do(load)
	name, ok := byOUI[uint32(hw[0])<<16|uint32(hw[1])<<8|uint32(hw[2])]
	return name, ok
}

// Listed is the date the embedded listing was downloaded from IEEE (YYYY-MM-DD).
func Listed() string {
	once.Do(load)
	return listed
}

// Len is the number of blocks known (for tests and the about page).
func Len() int {
	once.Do(load)
	return len(byOUI)
}
