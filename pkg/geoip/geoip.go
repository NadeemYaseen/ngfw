// Package geoip answers country and ASN lookups from DB-IP Lite CSV files (TEL-08). The data is
// CC BY 4.0: products that show it must credit "IP geolocation by DB-IP" (Attribution).
//
// Files: dbip-country-lite-YYYY-MM.csv[.gz] ("start,end,CC") and dbip-asn-lite-YYYY-MM.csv[.gz]
// ("start,end,ASN,organisation"). Ranges are kept as sorted 16-byte keys (IPv4 mapped into IPv6)
// and searched with binary search; a monthly country file is ~0.6 M ranges, ~25 MB in memory.
package geoip

import (
	"bufio"
	"bytes"
	"compress/gzip"
	"context"
	"encoding/csv"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/netip"
	"os"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/gencore/ngfw/pkg/download"
)

// Attribution is the credit the DB-IP licence requires wherever results are shown.
const Attribution = "IP geolocation by DB-IP (https://db-ip.com), CC BY 4.0"

type countryRange struct {
	start, end [16]byte
	cc         [2]byte
}

type asnRange struct {
	start, end [16]byte
	asn        uint32
	org        string
}

// DB is an immutable lookup table.
type DB struct {
	countries []countryRange
	asns      []asnRange
}

// Result of a lookup; zero fields mean unknown.
type Result struct {
	Country string
	ASN     uint32
	Org     string
}

func key(a netip.Addr) [16]byte { return a.As16() }

func cmp(a, b [16]byte) int { return bytes.Compare(a[:], b[:]) }

// open wraps r with gzip decompression when the stream starts with the gzip magic.
func open(r io.Reader) (io.Reader, error) {
	br := bufio.NewReaderSize(r, 64<<10)
	magic, err := br.Peek(2)
	if err == nil && magic[0] == 0x1f && magic[1] == 0x8b {
		return gzip.NewReader(br)
	}
	return br, nil
}

func parseRange(start, end string) ([16]byte, [16]byte, error) {
	s, err := netip.ParseAddr(start)
	if err != nil {
		return [16]byte{}, [16]byte{}, err
	}
	e, err := netip.ParseAddr(end)
	if err != nil || s.Is4() != e.Is4() {
		return [16]byte{}, [16]byte{}, fmt.Errorf("bad range %s-%s", start, end)
	}
	ks, ke := key(s), key(e)
	if cmp(ks, ke) > 0 {
		return ks, ke, fmt.Errorf("inverted range %s-%s", start, end)
	}
	return ks, ke, nil
}

// Load reads the country file and, optionally (nil), the ASN file.
func Load(country, asn io.Reader) (*DB, error) {
	db := &DB{}
	if country != nil {
		r, err := open(country)
		if err != nil {
			return nil, err
		}
		cr := csv.NewReader(r)
		cr.FieldsPerRecord = -1
		cr.ReuseRecord = true
		for line := 1; ; line++ {
			rec, err := cr.Read()
			if errors.Is(err, io.EOF) {
				break
			}
			if err != nil {
				return nil, fmt.Errorf("geoip: country line %d: %w", line, err)
			}
			if len(rec) < 3 || len(rec[2]) != 2 {
				return nil, fmt.Errorf("geoip: country line %d: want start,end,CC", line)
			}
			s, e, err := parseRange(rec[0], rec[1])
			if err != nil {
				return nil, fmt.Errorf("geoip: country line %d: %w", line, err)
			}
			db.countries = append(db.countries, countryRange{start: s, end: e, cc: [2]byte{rec[2][0], rec[2][1]}})
		}
		sort.Slice(db.countries, func(i, j int) bool { return cmp(db.countries[i].start, db.countries[j].start) < 0 })
	}
	if asn != nil {
		r, err := open(asn)
		if err != nil {
			return nil, err
		}
		cr := csv.NewReader(r)
		cr.FieldsPerRecord = -1
		orgs := map[string]string{} // intern organisation names
		for line := 1; ; line++ {
			rec, err := cr.Read()
			if errors.Is(err, io.EOF) {
				break
			}
			if err != nil {
				return nil, fmt.Errorf("geoip: asn line %d: %w", line, err)
			}
			if len(rec) < 3 {
				return nil, fmt.Errorf("geoip: asn line %d: want start,end,ASN[,org]", line)
			}
			s, e, err := parseRange(rec[0], rec[1])
			if err != nil {
				return nil, fmt.Errorf("geoip: asn line %d: %w", line, err)
			}
			n, err := strconv.ParseUint(rec[2], 10, 32)
			if err != nil {
				return nil, fmt.Errorf("geoip: asn line %d: bad ASN %q", line, rec[2])
			}
			org := ""
			if len(rec) > 3 {
				if v, ok := orgs[rec[3]]; ok {
					org = v
				} else {
					org = rec[3]
					orgs[org] = org
				}
			}
			db.asns = append(db.asns, asnRange{start: s, end: e, asn: uint32(n), org: org})
		}
		sort.Slice(db.asns, func(i, j int) bool { return cmp(db.asns[i].start, db.asns[j].start) < 0 })
	}
	return db, nil
}

// Public reports whether a lookup makes sense for a (private addresses have no geography).
func Public(a netip.Addr) bool {
	a = a.Unmap()
	if !a.IsValid() || a.IsUnspecified() || a.IsLoopback() || a.IsPrivate() || a.IsLinkLocalUnicast() || a.IsMulticast() {
		return false
	}
	if a.Is4() {
		b := a.As4()
		if b[0] == 100 && b[1]&0xc0 == 64 { // 100.64.0.0/10 carrier-grade NAT
			return false
		}
	}
	return true
}

// Lookup returns what the tables know about a.
func (db *DB) Lookup(a netip.Addr) Result {
	var res Result
	if db == nil || !a.IsValid() {
		return res
	}
	k := key(a)
	if i := sort.Search(len(db.countries), func(i int) bool { return cmp(db.countries[i].start, k) > 0 }) - 1; i >= 0 && cmp(k, db.countries[i].end) <= 0 {
		res.Country = string(db.countries[i].cc[:])
	}
	if i := sort.Search(len(db.asns), func(i int) bool { return cmp(db.asns[i].start, k) > 0 }) - 1; i >= 0 && cmp(k, db.asns[i].end) <= 0 {
		res.ASN, res.Org = db.asns[i].asn, db.asns[i].org
	}
	return res
}

// Len returns the number of country and ASN ranges.
func (db *DB) Len() (countries, asns int) { return len(db.countries), len(db.asns) }

// Holder serves lookups from the current DB and reloads it when the files change.
type Holder struct {
	countryPath, asnPath string
	db                   atomic.Pointer[DB]
	mu                   sync.Mutex
	modCountry, modASN   time.Time
}

// NewHolder creates a holder for the given files ("" = not used).
func NewHolder(countryPath, asnPath string) *Holder {
	return &Holder{countryPath: countryPath, asnPath: asnPath}
}

func modTime(p string) time.Time {
	if p == "" {
		return time.Time{}
	}
	st, err := os.Stat(p)
	if err != nil {
		return time.Time{}
	}
	return st.ModTime()
}

// Reload loads the files when either changed; it reports whether a new DB was installed. A
// failed load keeps the previous DB.
func (h *Holder) Reload() (bool, error) {
	h.mu.Lock()
	defer h.mu.Unlock()
	mc, ma := modTime(h.countryPath), modTime(h.asnPath)
	if h.db.Load() != nil && mc.Equal(h.modCountry) && ma.Equal(h.modASN) {
		return false, nil
	}
	var cr, ar io.Reader
	if h.countryPath != "" {
		f, err := os.Open(h.countryPath)
		if err != nil {
			return false, err
		}
		defer f.Close()
		cr = f
	}
	if h.asnPath != "" {
		f, err := os.Open(h.asnPath)
		if err != nil {
			return false, err
		}
		defer f.Close()
		ar = f
	}
	db, err := Load(cr, ar)
	if err != nil {
		return false, err
	}
	h.db.Store(db)
	h.modCountry, h.modASN = mc, ma
	return true, nil
}

// Lookup uses the current DB (zero result before the first successful load).
func (h *Holder) Lookup(a netip.Addr) Result { return h.db.Load().Lookup(a) }

// CountryPrefixes returns the prefixes of a country from the current DB (nil before the first
// successful load).
func (h *Holder) CountryPrefixes(cc string) []netip.Prefix {
	db := h.db.Load()
	if db == nil {
		return nil
	}
	return db.CountryPrefixes(cc)
}

// CountryPrefixes returns the CIDR prefixes covering a country's ranges (ISO 3166-1 alpha-2,
// case-insensitive), sorted; IPv4 ranges come out as IPv4 prefixes.
func (db *DB) CountryPrefixes(cc string) []netip.Prefix {
	if db == nil || len(cc) != 2 {
		return nil
	}
	want := [2]byte{upper(cc[0]), upper(cc[1])}
	var out []netip.Prefix
	for _, r := range db.countries {
		if r.cc != want {
			continue
		}
		out = append(out, rangeToPrefixes(netip.AddrFrom16(r.start).Unmap(), netip.AddrFrom16(r.end).Unmap())...)
	}
	return out
}

func upper(b byte) byte {
	if b >= 'a' && b <= 'z' {
		return b - 32
	}
	return b
}

// rangeToPrefixes splits [lo, hi] into the fewest CIDR prefixes.
func rangeToPrefixes(lo, hi netip.Addr) []netip.Prefix {
	var out []netip.Prefix
	if !lo.IsValid() || !hi.IsValid() || lo.Is4() != hi.Is4() || hi.Less(lo) {
		return nil
	}
	bits := lo.BitLen()
	for {
		// The largest prefix starting at lo that stays within [lo, hi].
		n := bits
		for n > 0 {
			p := netip.PrefixFrom(lo, n-1).Masked()
			if p.Addr() != lo || lastAddr(p).Compare(hi) > 0 {
				break
			}
			n--
		}
		p := netip.PrefixFrom(lo, n)
		out = append(out, p)
		last := lastAddr(p)
		if last.Compare(hi) >= 0 {
			return out
		}
		lo = last.Next()
		if !lo.IsValid() {
			return out
		}
	}
}

func lastAddr(p netip.Prefix) netip.Addr {
	b := p.Masked().Addr().AsSlice()
	for i := range b {
		for j := 0; j < 8; j++ {
			if i*8+j >= p.Bits() {
				b[i] |= 0x80 >> j
			}
		}
	}
	a, _ := netip.AddrFromSlice(b)
	return a
}

// DefaultBaseURL is where DB-IP publishes the free monthly files.
const DefaultBaseURL = "https://download.db-ip.com/free"

// Files names the two local files Update writes.
var Files = map[string]string{"country": "dbip-country-lite.csv.gz", "asn": "dbip-asn-lite.csv.gz"}

// Update downloads the month's country and ASN files (falling back to the previous month, as the
// new files appear a few days into a month), validates them by loading, and atomically replaces
// the files in dir. It returns the month used.
func Update(ctx context.Context, client *http.Client, baseURL, dir string, now time.Time) (string, error) {
	if client == nil {
		client = download.Default()
	}
	if baseURL == "" {
		baseURL = DefaultBaseURL
	}
	if err := os.MkdirAll(dir, 0o755); err != nil {
		return "", err
	}
	var lastErr error
	for _, month := range []string{now.UTC().Format("2006-01"), now.UTC().AddDate(0, -1, 0).Format("2006-01")} {
		tmp := map[string]string{}
		ok := true
		for kind, name := range Files {
			url := fmt.Sprintf("%s/dbip-%s-lite-%s.csv.gz", strings.TrimRight(baseURL, "/"), kind, month)
			p, err := fetchFile(ctx, client, url, filepath.Join(dir, "."+name+".new"))
			if err != nil {
				lastErr, ok = err, false
				break
			}
			tmp[kind] = p
		}
		if !ok {
			for _, p := range tmp {
				_ = os.Remove(p)
			}
			continue
		}
		cf, err := os.Open(tmp["country"])
		if err != nil {
			return "", err
		}
		af, err := os.Open(tmp["asn"])
		if err != nil {
			cf.Close()
			return "", err
		}
		_, err = Load(cf, af)
		cf.Close()
		af.Close()
		if err != nil {
			for _, p := range tmp {
				_ = os.Remove(p)
			}
			return "", fmt.Errorf("geoip: downloaded files do not load: %w", err)
		}
		for kind, p := range tmp {
			if err := os.Rename(p, filepath.Join(dir, Files[kind])); err != nil {
				return "", err
			}
		}
		return month, nil
	}
	return "", fmt.Errorf("geoip: no DB-IP files for this or last month: %w", lastErr)
}

func fetchFile(ctx context.Context, client *http.Client, url, dest string) (string, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, url, nil)
	if err != nil {
		return "", err
	}
	req.Header.Set("User-Agent", "gencore-agent geoip-update")
	resp, err := download.Do(client, req, 0)
	if err != nil {
		return "", err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return "", fmt.Errorf("%s: %s", url, resp.Status)
	}
	f, err := os.OpenFile(dest, os.O_WRONLY|os.O_CREATE|os.O_TRUNC, 0o644)
	if err != nil {
		return "", err
	}
	if _, err := io.Copy(f, io.LimitReader(resp.Body, 512<<20)); err != nil {
		f.Close()
		os.Remove(dest)
		return "", err
	}
	return dest, f.Close()
}
