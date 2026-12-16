package identity

import (
	"context"
	"encoding/json"
	"log/slog"
	"net"
	"os"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/gencore/ngfw/agent/internal/telemetry"
	"github.com/gencore/ngfw/pkg/appconfig"
)

type captureSink struct {
	mu   sync.Mutex
	rows []Row
}

func (s *captureSink) Write(_ context.Context, _ string, rows []byte, _ int) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	for _, l := range strings.Split(strings.TrimRight(string(rows), "\n"), "\n") {
		var r Row
		_ = json.Unmarshal([]byte(l), &r)
		s.rows = append(s.rows, r)
	}
	return nil
}
func (s *captureSink) Ping(context.Context) error { return nil }
func (s *captureSink) take() []Row {
	s.mu.Lock()
	defer s.mu.Unlock()
	out := s.rows
	s.rows = nil
	return out
}

// fakeKea answers one JSON response per connection, like Kea's control socket.
func fakeKea(t *testing.T, respond func(cmd string) string) func(ctx context.Context, socket string) (net.Conn, error) {
	return func(context.Context, string) (net.Conn, error) {
		client, server := net.Pipe()
		go func() {
			defer server.Close()
			var req map[string]any
			_ = json.NewDecoder(server).Decode(&req)
			cmd, _ := req["command"].(string)
			_, _ = server.Write([]byte(respond(cmd)))
		}()
		return client, nil
	}
}

const leases = `{"result":0,"text":"2 IPv4 lease(s) found.","arguments":{"leases":[
 {"ip-address":"10.20.10.50","hw-address":"52:54:00:12:34:56","hostname":"printer.","valid-lft":43200,"cltt":1763290000,"subnet-id":1,"state":0},
 {"ip-address":"10.20.10.101","hw-address":"aa:bb:cc:dd:ee:ff","hostname":"","valid-lft":43200,"cltt":1763290100,"subnet-id":1,"state":0},
 {"ip-address":"10.20.10.102","hw-address":"aa:bb:cc:dd:ee:01","hostname":"gone","valid-lft":43200,"cltt":1763290100,"subnet-id":1,"state":2},
 {"ip-address":"bogus","hw-address":"aa:bb:cc:dd:ee:02","valid-lft":1,"cltt":1,"subnet-id":1,"state":0}
]}}`

func TestKeaLeasesEmitChangesOnly(t *testing.T) {
	sink := &captureSink{}
	p, err := telemetry.New(telemetry.Options{Sink: sink, DeviceID: "dev-1", Logger: slog.New(slog.DiscardHandler)})
	if err != nil {
		t.Fatal(err)
	}
	tbl, _ := p.Table("client_identity", telemetry.Policy{})
	response := leases
	var cmds []string
	now := time.Date(2026, 11, 16, 12, 0, 0, 0, time.UTC)
	k := NewKeaLeases(KeaOptions{
		Logger: slog.New(slog.DiscardHandler), Now: func() time.Time { return now },
		Subnets: func() map[int]Subnet { return map[int]Subnet{1: {Interface: "bond0.10", Zone: "lan", VLAN: 10}} },
		Dial:    fakeKea(t, func(cmd string) string { cmds = append(cmds, cmd); return response }),
	})
	ctx := context.Background()
	if err := k.Poll(ctx, tbl, "dev-1"); err != nil {
		t.Fatal(err)
	}
	p.Flush(ctx, "client_identity")
	rows := sink.take()
	if len(rows) != 2 || cmds[0] != "lease4-get-all" {
		t.Fatalf("rows = %+v cmds=%v", rows, cmds)
	}
	r := rows[0]
	if r.IP != "::ffff:10.20.10.50" || r.MAC != "52:54:00:12:34:56" || r.Hostname != "printer" || r.Zone != "lan" || r.VLAN != 10 || r.UserSource != "dhcp" || r.DeviceID != "dev-1" {
		t.Fatalf("row = %+v", r)
	}
	if r.ValidUntil != time.Unix(1763290000+43200, 0).UTC().Format("2006-01-02T15:04:05.000Z07:00") {
		t.Fatalf("valid_until = %s", r.ValidUntil)
	}
	// Unchanged leases are not re-emitted; a renewed one is.
	now = now.Add(time.Minute)
	response = strings.Replace(leases, `"cltt":1763290100`, `"cltt":1763290200`, 1)
	_ = k.Poll(ctx, tbl, "dev-1")
	p.Flush(ctx, "client_identity")
	rows = sink.take()
	if len(rows) != 1 || rows[0].IP != "::ffff:10.20.10.101" {
		t.Fatalf("changed rows = %+v", rows)
	}
	// After the refresh interval every active lease is emitted again.
	now = now.Add(2 * time.Hour)
	_ = k.Poll(ctx, tbl, "dev-1")
	p.Flush(ctx, "client_identity")
	if rows = sink.take(); len(rows) != 2 {
		t.Fatalf("refresh rows = %d", len(rows))
	}
	// Empty and error results.
	response = `{"result":3,"text":"0 IPv4 lease(s) found."}`
	if err := k.Poll(ctx, tbl, "dev-1"); err != nil {
		t.Fatalf("empty result: %v", err)
	}
	if len(k.seen) != 0 {
		t.Fatal("released leases not forgotten")
	}
	response = `{"result":1,"text":"unable to forward command"}`
	if err := k.Poll(ctx, tbl, "dev-1"); err == nil || !strings.Contains(err.Error(), "unable to forward") {
		t.Fatalf("error result: %v", err)
	}
	// Control-agent style array response.
	response = "[" + leases + "]"
	if err := k.Poll(ctx, tbl, "dev-1"); err != nil {
		t.Fatalf("array response: %v", err)
	}
}

func TestSubnetsFromConfig(t *testing.T) {
	b, err := os.ReadFile("../../../pkg/appconfig/testdata/example.json")
	if err != nil {
		t.Fatal(err)
	}
	var cfg appconfig.Config
	if err := json.Unmarshal(b, &cfg); err != nil {
		t.Fatal(err)
	}
	m := SubnetsFromConfig(&cfg)
	if got := m[1]; got.Interface != "bond0.10" || got.VLAN != 10 || got.Zone == "" {
		t.Fatalf("subnet 1 = %+v", got)
	}
	if len(SubnetsFromConfig(appconfig.Factory())) != 0 || len(SubnetsFromConfig(nil)) != 0 {
		t.Fatal("factory config has no DHCP subnets")
	}
}

// TestLeases: active leases only (not reclaimed or malformed), sorted by address numerically,
// with the subnet's interface and zone and the expiry time.
func TestLeases6(t *testing.T) {
	var cmd string
	k := NewKeaLeases(KeaOptions{V6: true,
		Logger:  slog.New(slog.DiscardHandler),
		Subnets: func() map[int]Subnet { return map[int]Subnet{1: {Interface: "bond0.10", Zone: "lan"}} },
		Dial: fakeKea(t, func(c string) string {
			cmd = c
			return `{"result":0,"arguments":{"leases":[
			{"ip-address":"2001:db8:10::1001","duid":"00:01:00:01:2c:5a:3b:11:52:54:00:12:34:56","hw-address":"52:54:00:12:34:56","hostname":"pc.","valid-lft":43200,"cltt":1763290000,"subnet-id":1,"state":0,"type":"IA_NA"},
			{"ip-address":"2001:db8:10::1000","duid":"00:03:00:01:52:54:00:aa:bb:cc","valid-lft":43200,"cltt":1763290000,"subnet-id":1,"state":0,"type":"IA_NA"},
			{"ip-address":"2001:db8:99::","duid":"00:03:00:01:52:54:00:aa:bb:cc","prefix-len":56,"valid-lft":43200,"cltt":1763290000,"subnet-id":1,"state":0,"type":"IA_PD"},
			{"ip-address":"2001:db8:10::1002","duid":"00:03:00:01:52:54:00:aa:bb:dd","valid-lft":43200,"cltt":1763290000,"subnet-id":1,"state":2,"type":"IA_NA"}]}}`
		}),
	})
	ls, err := k.Leases(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(cmd, "lease6-get-all") || len(ls) != 2 || ls[0].IP != "2001:db8:10::1000" || ls[0].MAC != "" || ls[0].DUID != "00:03:00:01:52:54:00:aa:bb:cc" {
		t.Fatalf("v6 leases (%s): %+v", cmd, ls)
	}
	if l := ls[1]; l.MAC != "52:54:00:12:34:56" || l.Hostname != "pc" || l.Interface != "bond0.10" || l.Zone != "lan" {
		t.Fatalf("lease: %+v", l)
	}
}

func TestLeases(t *testing.T) {
	k := NewKeaLeases(KeaOptions{
		Logger:  slog.New(slog.DiscardHandler),
		Subnets: func() map[int]Subnet { return map[int]Subnet{1: {Interface: "bond0.10", Zone: "lan", VLAN: 10}} },
		Dial:    fakeKea(t, func(string) string { return leases }),
	})
	ls, err := k.Leases(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	if len(ls) != 2 || ls[0].IP != "10.20.10.50" || ls[1].IP != "10.20.10.101" {
		t.Fatalf("leases (want .50 before .101, reclaimed and bogus dropped): %+v", ls)
	}
	if l := ls[0]; l.Hostname != "printer" || l.Interface != "bond0.10" || l.Zone != "lan" || l.MAC != "52:54:00:12:34:56" ||
		!l.Expires.Equal(time.Unix(1763290000+43200, 0)) {
		t.Fatalf("lease: %+v", l)
	}
}
