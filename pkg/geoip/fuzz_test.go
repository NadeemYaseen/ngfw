package geoip

import (
	"bytes"
	"net/netip"
	"testing"
)

// FuzzLoad: arbitrary files never crash the loader, and loaded tables answer lookups.
func FuzzLoad(f *testing.F) {
	f.Add([]byte(countryCSV), []byte(asnCSV))
	f.Add([]byte("1.0.0.0,1.0.0.255,AU"), []byte("::,::1,1,\"x\"\"y\""))
	f.Add(gz(countryCSV), []byte{0x1f, 0x8b, 0})
	f.Fuzz(func(t *testing.T, country, asn []byte) {
		db, err := Load(bytes.NewReader(country), bytes.NewReader(asn))
		if err != nil {
			return
		}
		for _, a := range []string{"0.0.0.0", "1.0.0.1", "8.8.8.8", "255.255.255.255", "::", "2001:db8::1", "ffff:ffff:ffff:ffff:ffff:ffff:ffff:ffff"} {
			_ = db.Lookup(netip.MustParseAddr(a))
		}
	})
}
