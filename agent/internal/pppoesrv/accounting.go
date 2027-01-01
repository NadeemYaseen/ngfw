package pppoesrv

import (
	"bufio"
	"context"
	"crypto/md5" //nolint:gosec // RFC 2866 authenticators
	"crypto/rand"
	"encoding/binary"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"os"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
	"time"

	"github.com/gencore/ngfw/pkg/appconfig"
	"github.com/gencore/ngfw/pkg/ipdr"
)

// Accounting records (ADR-0093 §5) and external RADIUS accounting (§6).

// Record is one accounting record of a session.
type Record struct {
	// Type is start, interim or stop.
	Type      string    `json:"type"`
	Time      time.Time `json:"time"`
	SessionID string    `json:"session_id"`
	User      string    `json:"user"`
	MAC       string    `json:"mac"`
	Address   string    `json:"address"`
	Profile   string    `json:"profile"`
	Notice    string    `json:"notice,omitempty"`
	Since     time.Time `json:"since"`
	Seconds   uint64    `json:"seconds"`
	// InBytes came from the subscriber, OutBytes went to them.
	InBytes  uint64 `json:"in_bytes"`
	OutBytes uint64 `json:"out_bytes"`
	Cause    string `json:"cause,omitempty"`
}

// keepMonths is how long records are kept.
const keepMonths = 13

func (s *Service) acctDir() string {
	if s.StateDir == "" {
		return ""
	}
	return filepath.Join(s.StateDir, "accounting")
}

// record writes a session's record and queues it for the external servers. s.mu is held.
func (s *Service) record(cfg *appconfig.Config, a *sessionAcct, typ, cause string, now time.Time) {
	since := now
	if !a.s.Since.IsZero() && !a.s.Since.After(now) {
		since = a.s.Since
	}
	r := Record{Type: typ, Time: now.UTC(), SessionID: a.id, User: a.s.User, MAC: a.s.MAC, Address: a.s.Address.String(),
		Profile: a.s.Profile, Notice: a.s.Notice, Since: since.UTC(), Seconds: uint64(now.Sub(since) / time.Second),
		InBytes: a.in, OutBytes: a.out, Cause: cause}
	if s.OnRecord != nil {
		s.OnRecord(r)
	}
	if dir := s.acctDir(); dir != "" {
		if err := appendRecord(dir, r, now.In(s.location(cfg))); err != nil {
			s.Log.Warn("writing a PPPoE accounting record", "err", err)
		}
	}
	select {
	case s.acctQ <- acctRequest{r: r, queued: now}:
	default:
		s.Log.Warn("PPPoE accounting queue full: record not sent to the accounting servers", "user", r.User, "type", r.Type)
	}
}

func appendRecord(dir string, r Record, t time.Time) error {
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return err
	}
	name := filepath.Join(dir, t.Format("2006-01")+".jsonl")
	fresh := false
	if _, err := os.Stat(name); errors.Is(err, os.ErrNotExist) {
		fresh = true
	}
	f, err := os.OpenFile(name, os.O_CREATE|os.O_APPEND|os.O_WRONLY, 0o600)
	if err != nil {
		return err
	}
	b, _ := json.Marshal(r)
	_, err = f.Write(append(b, '\n'))
	if cerr := f.Close(); err == nil {
		err = cerr
	}
	if fresh { // a new month: drop the files past retention
		cut := t.AddDate(0, -keepMonths, 0).Format("2006-01")
		old, _ := filepath.Glob(filepath.Join(dir, "*.jsonl"))
		for _, o := range old {
			if strings.TrimSuffix(filepath.Base(o), ".jsonl") < cut {
				_ = os.Remove(o)
			}
		}
	}
	return err
}

// Records returns the records from from to to (by record time), oldest first; user, when set,
// selects one user (case-insensitive).
func (s *Service) Records(from, to time.Time, user string) ([]Record, error) {
	dir := s.acctDir()
	out := []Record{}
	if dir == "" {
		return out, nil
	}
	files, err := filepath.Glob(filepath.Join(dir, "*.jsonl"))
	if err != nil {
		return nil, err
	}
	sort.Strings(files)
	// Files are named by the local month; a day of margin covers time zones.
	lo, hi := from.AddDate(0, 0, -1).Format("2006-01"), to.AddDate(0, 0, 1).Format("2006-01")
	for _, f := range files {
		m := strings.TrimSuffix(filepath.Base(f), ".jsonl")
		if m < lo || m > hi {
			continue
		}
		fh, err := os.Open(f)
		if err != nil {
			return nil, err
		}
		sc := bufio.NewScanner(fh)
		for sc.Scan() {
			var r Record
			if json.Unmarshal(sc.Bytes(), &r) != nil {
				continue
			}
			if r.Time.Before(from) || r.Time.After(to) || (user != "" && !strings.EqualFold(r.User, user)) {
				continue
			}
			out = append(out, r)
		}
		_ = fh.Close()
	}
	sort.SliceStable(out, func(i, j int) bool { return out[i].Time.Before(out[j].Time) })
	return out, nil
}

// CSV renders records as CSV with a header line.
func CSV(rs []Record) []byte {
	var b strings.Builder
	b.WriteString("type,time,session_id,user,mac,address,profile,notice,since,seconds,in_bytes,out_bytes,cause\n")
	q := func(v string) string {
		v = ipdr.CSVSafe(v)
		if strings.ContainsAny(v, ",\"\n") {
			return `"` + strings.ReplaceAll(v, `"`, `""`) + `"`
		}
		return v
	}
	for _, r := range rs {
		fmt.Fprintf(&b, "%s,%s,%s,%s,%s,%s,%s,%s,%s,%d,%d,%d,%s\n", r.Type, r.Time.Format(time.RFC3339), r.SessionID, q(r.User), r.MAC, r.Address,
			q(r.Profile), r.Notice, r.Since.Format(time.RFC3339), r.Seconds, r.InBytes, r.OutBytes, r.Cause)
	}
	return []byte(b.String())
}

// ---- external accounting (RFC 2866)

type acctRequest struct {
	r      Record
	queued time.Time
}

// RFC 2866 attributes and values.
const (
	attrNASIdentifier      = 32
	attrAcctDelayTime      = 41
	attrAcctInputOctets    = 42
	attrAcctOutputOctets   = 43
	attrAcctSessionTime    = 46
	attrAcctTerminateCause = 49
	attrAcctInputGigawords = 52
	attrAcctOutputGigaword = 53
	attrNASPortType        = 61
	nasPortTypeVirtual     = 5
)

var acctStatus = map[string]uint32{"start": 1, "stop": 2, "interim": 3}

var terminateCause = map[string]uint32{
	causeClient: 1, causeAdmin: 6, causeRevoked: 6, causeQuota: 5, causeExpired: 5, causeNotice: 6, causeDuplicate: 6, causeServer: 10,
}

// acctPacket encodes an Accounting-Request for r.
func acctPacket(r Record, id byte, secret []byte, delay time.Duration, nas string) []byte {
	p := &packet{code: codeAccountingRequest, id: id}
	p.addUint32(attrAcctStatusType, acctStatus[r.Type])
	p.add(attrAcctSessionID, []byte(r.SessionID))
	p.add(attrUserName, []byte(r.User))
	if a, err := netip.ParseAddr(r.Address); err == nil && a.Is4() {
		p.addAddr(attrFramedIPAddress, a)
	}
	p.add(attrCallingStationID, []byte(r.MAC))
	p.add(attrNASIdentifier, []byte(nas))
	p.addUint32(attrNASPortType, nasPortTypeVirtual)
	if delay > time.Second {
		p.addUint32(attrAcctDelayTime, uint32(delay/time.Second))
	}
	if r.Type != "start" {
		p.addUint32(attrAcctSessionTime, uint32(min(r.Seconds, 1<<32-1)))
		p.addUint32(attrAcctInputOctets, uint32(r.InBytes))
		p.addUint32(attrAcctOutputOctets, uint32(r.OutBytes))
		p.addUint32(attrAcctInputGigawords, uint32(r.InBytes>>32))
		p.addUint32(attrAcctOutputGigaword, uint32(r.OutBytes>>32))
	}
	if r.Type == "stop" {
		p.addUint32(attrAcctTerminateCause, terminateCause[r.Cause])
	}
	b := p.encode()
	// Request Authenticator: MD5(Code+ID+Length+16 zero octets+Attributes+Secret).
	h := md5.New() //nolint:gosec // RFC 2866
	h.Write(b)
	h.Write(secret)
	copy(b[4:20], h.Sum(nil))
	return b
}

// SendAccounting delivers queued records to the configured servers until ctx ends: 3 tries
// 3 s apart per server, then the record is dropped there (the local record stays).
func (s *Service) SendAccounting(ctx context.Context) {
	for {
		var q acctRequest
		select {
		case <-ctx.Done():
			return
		case q = <-s.acctQ:
		}
		cfg, srv := s.server()
		if srv == nil || len(srv.AccountingServers) == 0 {
			continue
		}
		nas := "gencore"
		if cfg != nil && cfg.System.Hostname != "" {
			nas = cfg.System.Hostname
		}
		for _, as := range srv.AccountingServers {
			secret, err := s.Secret(as.Secret)
			if err != nil {
				s.Log.Warn("PPPoE accounting server secret", "server", as.Address, "err", err)
				continue
			}
			port := as.Port
			if port == 0 {
				port = 1813
			}
			addr := net.JoinHostPort(as.Address, strconv.Itoa(port))
			var idb [1]byte
			_, _ = rand.Read(idb[:])
			ok := false
			for try := 0; try < 3 && !ok && ctx.Err() == nil; try++ {
				ok = acctExchange(ctx, addr, acctPacket(q.r, idb[0], []byte(secret), time.Since(q.queued), nas), []byte(secret))
			}
			if !ok {
				s.Log.Warn("PPPoE accounting server did not answer; record dropped there", "server", addr, "user", q.r.User, "type", q.r.Type)
			}
		}
	}
}

// acctExchange sends one request and waits 3 s for a valid Accounting-Response.
func acctExchange(ctx context.Context, addr string, req, secret []byte) bool {
	d := net.Dialer{}
	c, err := d.DialContext(ctx, "udp", addr)
	if err != nil {
		return false
	}
	defer c.Close()
	_ = c.SetDeadline(time.Now().Add(3 * time.Second))
	if _, err := c.Write(req); err != nil {
		return false
	}
	buf := make([]byte, 4096)
	for {
		n, err := c.Read(buf)
		if err != nil {
			return false
		}
		b := buf[:n]
		if n < 20 || b[0] != codeAccountingResponse || b[1] != req[1] || int(binary.BigEndian.Uint16(b[2:4])) > n {
			continue
		}
		// Response Authenticator: MD5(Code+ID+Length+RequestAuth+Attributes+Secret).
		h := md5.New() //nolint:gosec // RFC 2866
		h.Write(b[:4])
		h.Write(req[4:20])
		h.Write(b[20:binary.BigEndian.Uint16(b[2:4])])
		h.Write(secret)
		if string(h.Sum(nil)) == string(b[4:20]) {
			return true
		}
	}
}
