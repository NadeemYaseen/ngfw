package policy

import (
	"encoding/json"
	"errors"
	"os"
	"reflect"
	"strings"
	"testing"
)

func loadExample(t *testing.T) *Policy {
	t.Helper()
	b, err := os.ReadFile("testdata/example.json")
	if err != nil {
		t.Fatal(err)
	}
	var p Policy
	dec := json.NewDecoder(strings.NewReader(string(b)))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&p); err != nil {
		t.Fatalf("decode example: %v", err)
	}
	return &p
}

func TestExampleIsValid(t *testing.T) {
	p := loadExample(t)
	if err := Validate(p); err != nil {
		t.Fatalf("example should validate:\n%v", err)
	}
	if len(p.Rules) != 6 || len(p.NATRules) != 3 || len(p.Zones) != 3 {
		t.Fatalf("unexpected example shape: %d rules %d nat %d zones", len(p.Rules), len(p.NATRules), len(p.Zones))
	}
}

func TestExampleRoundTrip(t *testing.T) {
	p := loadExample(t)
	b, err := json.Marshal(p)
	if err != nil {
		t.Fatal(err)
	}
	var q Policy
	if err := json.Unmarshal(b, &q); err != nil {
		t.Fatal(err)
	}
	if !reflect.DeepEqual(p, &q) {
		t.Fatal("round trip changed the policy")
	}
}

func TestNilPolicy(t *testing.T) {
	if err := Validate(nil); err == nil {
		t.Fatal("expected error for nil policy")
	}
}

// mutate applies f to a fresh copy of the example and returns the validation error.
func mutate(t *testing.T, f func(p *Policy)) error {
	t.Helper()
	p := loadExample(t)
	f(p)
	return Validate(p)
}

func TestInvalidCases(t *testing.T) {
	u8 := func(v uint8) *uint8 { return &v }
	cases := []struct {
		name   string
		mut    func(p *Policy)
		expect string // substring that must appear in the error
	}{
		{"unknown from zone", func(p *Policy) { p.Rules[1].From = []string{"guest"} }, `unknown zone "guest"`},
		{"queue without target", func(p *Policy) { p.Queues[1].Addresses = nil }, "set addresses or users"},
		{"queue any without zones", func(p *Policy) { p.Queues[0].Zones = nil }, `addresses "any" needs the zones`},
		{"queue zones without any", func(p *Policy) { p.Queues[1].Zones = []string{"lan"} }, `zones only apply with addresses "any"`},
		{"queue any zone", func(p *Policy) { p.Queues[0].Zones = []string{"any"} }, "would include the Internet"},
		{"queue unknown zone", func(p *Policy) { p.Queues[0].Zones = []string{"guest"} }, `unknown zone "guest"`},
		{"queue any mixed", func(p *Policy) { p.Queues[1].Addresses = []string{"any", "lan-net"} }, `cannot combine "any"`},
		{"queue fqdn", func(p *Policy) { p.Queues[1].Addresses = []string{"update-servers"} }, "is an FQDN"},
		{"queue country", func(p *Policy) { p.Queues[1].Addresses = []string{"blocked-countries"} }, "is a country"},
		{"queue group with country", func(p *Policy) {
			p.AddressObjects = append(p.AddressObjects, AddressObject{Name: "mixed", Type: AddressGroup, Members: []string{"lan-net", "blocked-countries"}})
			p.Queues[1].Addresses = []string{"mixed"}
		}, "has a member that is a country"},
		{"queue unknown address", func(p *Policy) { p.Queues[1].Addresses = []string{"ghost"} }, `address object "ghost" is unknown`},
		{"queue no rates", func(p *Policy) { p.Queues[0].DownloadKbps, p.Queues[0].UploadKbps = 0, 0 }, "set a download or an upload limit"},
		{"queue bad scope", func(p *Policy) { p.Queues[0].Per = "site" }, "per must be client, user or shared"},
		{"queue duplicate name", func(p *Policy) { p.Queues[1].Name = "lan-clients" }, "duplicate queue name"},
		{"queue duplicate user", func(p *Policy) { p.Queues[1].Users = []string{"alice", "Alice"} }, `duplicate user "Alice"`},
		{"queue rate too high", func(p *Policy) { p.Queues[0].DownloadKbps = MaxBandwidthKbps + 1 }, "rates are at most"},
		{"icmp timeout too short", func(p *Policy) { p.Defaults.SessionTimeouts = &SessionTimeouts{ICMP: 2} }, "session_timeouts.icmp 2 is out of range"},
		{"tcp timeout too long", func(p *Policy) { p.Defaults.SessionTimeouts = &SessionTimeouts{TCPEstablished: 90000} }, "session_timeouts.tcp_established 90000 is out of range"},
		{"nat session limit too small", func(p *Policy) { p.Defaults.NATSessionLimit = 10 }, "nat_session_limit 10 is out of range"},
		{"nat session limit too large", func(p *Policy) { p.Defaults.NATSessionLimit = 1 << 20 }, "nat_session_limit 1048576 is out of range"},
		{"unknown to zone", func(p *Policy) { p.Rules[1].To = []string{"wan", "nope"} }, `unknown zone "nope"`},
		{"any mixed with zone", func(p *Policy) { p.Rules[1].To = []string{"any", "wan"} }, `cannot combine "any"`},
		{"empty from", func(p *Policy) { p.Rules[1].From = nil }, "from must list at least one zone"},
		{"reserved zone name", func(p *Policy) { p.Zones[0].Name = "any" }, "is reserved"},
		{"duplicate zone", func(p *Policy) { p.Zones[2].Name = "lan" }, `duplicate zone name "lan"`},
		{"interface in two zones", func(p *Policy) { p.Zones[2].Interfaces = []string{"eth1"} }, `interface "eth1" already belongs to zone "lan"`},
		{"bad cidr", func(p *Policy) { p.AddressObjects[0].Values = []string{"10.10.0.0/33"} }, `invalid prefix "10.10.0.0/33"`},
		{"bad range order", func(p *Policy) { p.AddressObjects[5].Values = []string{"10.10.1.20-10.10.1.10"} }, "end is before start"},
		{"mixed family range", func(p *Policy) { p.AddressObjects[5].Values = []string{"10.0.0.1-fd00::1"} }, "mixed address families"},
		{"bad fqdn", func(p *Policy) { p.AddressObjects[8].Values = []string{"not a host"} }, "invalid FQDN"},
		{"bad country", func(p *Policy) { p.AddressObjects[9].Values = []string{"usa"} }, "invalid ISO 3166-1"},
		{"multicast mac", func(p *Policy) {
			p.AddressObjects[9] = AddressObject{Name: "tv", Type: AddressMAC, Values: []string{"3c:22:fb:12:34:56", "01:00:5e:00:00:01"}}
		}, `"01:00:5e:00:00:01" is not a device's MAC address`},
		{"short mac", func(p *Policy) {
			p.AddressObjects[9] = AddressObject{Name: "tv", Type: AddressMAC, Values: []string{"3c:22:fb"}}
		}, "is not a device's MAC address"},
		{"empty prefix values", func(p *Policy) { p.AddressObjects[0].Values = nil }, "requires at least one value"},
		{"group without members", func(p *Policy) { p.AddressObjects[4].Members = nil }, "group has no members"},
		{"unknown group member", func(p *Policy) { p.AddressObjects[4].Members = []string{"ghost"} }, `unknown member "ghost"`},
		{"address group cycle", func(p *Policy) {
			p.AddressObjects = append(p.AddressObjects,
				AddressObject{Name: "g1", Type: AddressGroup, Members: []string{"g2"}},
				AddressObject{Name: "g2", Type: AddressGroup, Members: []string{"g3"}},
				AddressObject{Name: "g3", Type: AddressGroup, Members: []string{"g1"}})
		}, "address object group cycle: g1 -> g2 -> g3 -> g1"},
		{"service group cycle", func(p *Policy) {
			p.ServiceObjects = append(p.ServiceObjects,
				ServiceObject{Name: "sg1", Protocol: ProtoGroup, Members: []string{"sg2"}},
				ServiceObject{Name: "sg2", Protocol: ProtoGroup, Members: []string{"sg1"}})
		}, "service object group cycle"},
		{"duplicate address name", func(p *Policy) { p.AddressObjects[1].Name = "lan-net" }, `duplicate address object name "lan-net"`},
		{"duplicate service name", func(p *Policy) { p.ServiceObjects[1].Name = "http" }, `duplicate service object name "http"`},
		{"bad port", func(p *Policy) { p.ServiceObjects[0].Ports = "80,99999" }, `invalid port "99999"`},
		{"port zero", func(p *Policy) { p.ServiceObjects[0].Ports = "0" }, "must be 1-65535"},
		{"port range reversed", func(p *Policy) { p.ServiceObjects[0].Ports = "2000-1000" }, "end before start"},
		{"icmp with ports", func(p *Policy) { p.ServiceObjects[6].Ports = "8" }, "ports not allowed for icmp"},
		{"icmp code without type", func(p *Policy) { p.ServiceObjects[6].ICMPType = nil; p.ServiceObjects[6].ICMPCode = u8(0) }, "icmp_code requires icmp_type"},
		{"unknown service in rule", func(p *Policy) { p.Rules[3].Services = []string{"gopher"} }, `unknown service object "gopher"`},
		{"unknown src object", func(p *Policy) { p.Rules[1].Src = []string{"nowhere"} }, `unknown src address object "nowhere"`},
		{"unknown app object", func(p *Policy) { p.Rules[2].Apps = []string{"gaming"} }, `unknown app object "gaming"`},
		{"unknown schedule", func(p *Policy) { p.Rules[2].Schedule = "weekend" }, `unknown schedule "weekend"`},
		{"bad action", func(p *Policy) { p.Rules[0].Action = "permit" }, `invalid action "permit"`},
		{"bad log mode", func(p *Policy) { p.Rules[0].Log = "verbose" }, `invalid log mode "verbose"`},
		{"dscp out of range", func(p *Policy) { p.Rules[2].DSCP = u8(64) }, "dscp 64 out of range"},
		{"ips on deny", func(p *Policy) { p.Rules[0].IPSProfile = "strict" }, "ips_profile only applies to action allow"},
		{"unknown bandwidth profile", func(p *Policy) { p.Rules[2].RateLimitKbps = 0; p.Rules[2].BandwidthProfile = "slow" }, `unknown bandwidth profile "slow"`},
		{"profile and rate limit", func(p *Policy) {
			p.BandwidthProfiles = []BandwidthProfile{{Name: "slow", DownloadKbps: 1000}}
			p.Rules[2].BandwidthProfile = "slow"
		}, "either bandwidth_profile or rate_limit_kbps"},
		{"profile without rates", func(p *Policy) { p.BandwidthProfiles = []BandwidthProfile{{Name: "slow"}} }, "set a download or an upload limit"},
		{"profile bad scope", func(p *Policy) { p.BandwidthProfiles = []BandwidthProfile{{Name: "slow", UploadKbps: 1, Per: "site"}} }, "per must be rule, user or client"},
		{"duplicate profile", func(p *Policy) {
			p.BandwidthProfiles = []BandwidthProfile{{Name: "slow", UploadKbps: 1}, {Name: "slow", UploadKbps: 2}}
		}, `duplicate bandwidth profile name "slow"`},
		{"limit on deny", func(p *Policy) { p.Rules[0].RateLimitKbps = 100 }, "bandwidth limits, dscp and priority only apply to action allow"},
		{"rule id not uuid", func(p *Policy) { p.Rules[0].ID = "rule-1" }, `id "rule-1" is not a UUID`},
		{"duplicate rule id", func(p *Policy) { p.Rules[1].ID = p.Rules[0].ID }, "duplicate rule id"},
		{"empty rule name", func(p *Policy) { p.Rules[0].Name = "" }, "name is required"},
		{"schedule both kinds", func(p *Policy) {
			p.Schedules[0].Absolute = &Absolute{Start: "2026-01-01T00:00:00Z", End: "2026-01-02T00:00:00Z"}
		}, "got both"},
		{"schedule neither kind", func(p *Policy) { p.Schedules[0].Recurring = nil }, "got none"},
		{"schedule bad weekday", func(p *Policy) { p.Schedules[0].Recurring.Days = []Weekday{"monday"} }, `invalid weekday "monday"`},
		{"schedule bad time", func(p *Policy) { p.Schedules[0].Recurring.Start = "8:00" }, `"8:00" is not HH:MM`},
		{"schedule hour 24", func(p *Policy) { p.Schedules[0].Recurring.End = "24:00" }, `"24:00" is not HH:MM`},
		{"schedule empty window", func(p *Policy) { p.Schedules[0].Recurring.End = "08:00" }, "empty window"},
		{"absolute bad rfc3339", func(p *Policy) { p.Schedules[1].Absolute.Start = "2026-12-01 22:00" }, "is not RFC 3339"},
		{"absolute end before start", func(p *Policy) { p.Schedules[1].Absolute.End = "2026-11-30T00:00:00Z" }, "end must be after"},
		{"wan rule unknown src", func(p *Policy) {
			p.WANRules = []WANRule{{ID: "6f1c9a3e-2b4d-4c8e-9f0a-1b2c3d4e5f60", Name: "voip", Src: []string{"ghost"}, Link: "fiber"}}
		}, `wan_rules[0] ("voip"): unknown src address object "ghost"`},
		{"wan rule no link", func(p *Policy) {
			p.WANRules = []WANRule{{ID: "6f1c9a3e-2b4d-4c8e-9f0a-1b2c3d4e5f60", Name: "voip"}}
		}, "link is required"},
		{"wan rule bad fallback", func(p *Policy) {
			p.WANRules = []WANRule{{ID: "6f1c9a3e-2b4d-4c8e-9f0a-1b2c3d4e5f60", Name: "voip", Link: "fiber", Fallback: "drop"}}
		}, `invalid fallback "drop"`},
		{"wan rule duplicate id", func(p *Policy) {
			r := WANRule{ID: "6f1c9a3e-2b4d-4c8e-9f0a-1b2c3d4e5f60", Name: "voip", Link: "fiber"}
			p.WANRules = []WANRule{r, r}
		}, "duplicate wan rule id"},
		{"snat without target", func(p *Policy) { p.NATRules[0].Translate = NATTranslate{} }, "snat requires exactly one of"},
		{"snat two targets", func(p *Policy) { p.NATRules[0].Translate.Interface = "eth0" }, "snat allows only one of"},
		{"snat pool wrong type", func(p *Policy) { p.NATRules[0].Translate.Pool = "update-servers" }, "must be a prefix or range object"},
		{"snat bad port range", func(p *Policy) { p.NATRules[0].Translate.PortRange = &PortRange{Start: 5000, End: 4000} }, "port_range invalid"},
		{"dnat without address", func(p *Policy) { p.NATRules[2].Translate.Address = "" }, "dnat requires translate.address"},
		{"dnat bad address", func(p *Policy) { p.NATRules[2].Translate.Address = "192.168.100.300" }, "is not an IP address"},
		{"dnat without match dst", func(p *Policy) { p.NATRules[2].Match.Dst = "" }, "dnat requires match.dst"},
		{"dnat icmp service", func(p *Policy) { p.NATRules[2].Match.Service = "ping" }, "must be tcp/udp/sctp"},
		{"dnat port without service", func(p *Policy) { p.NATRules[2].Match.Service = "" }, "translate.port requires match.service"},
		{"nat unknown zone", func(p *Policy) { p.NATRules[0].Match.FromZone = "guest" }, `unknown zone "guest" in match.from_zone`},
		{"nat unknown service", func(p *Policy) { p.NATRules[2].Match.Service = "gopher" }, `unknown service object "gopher"`},
		{"nat bad type", func(p *Policy) { p.NATRules[0].Type = "pat" }, `invalid nat type "pat"`},
		{"nat id not uuid", func(p *Policy) { p.NATRules[0].ID = "x" }, "is not a UUID"},
		{"static without address", func(p *Policy) {
			p.NATRules[0] = NATRule{ID: "7a2e3d4f-9999-4b6c-8d9e-0123456789ab", Name: "s", Type: NATStatic, Match: NATMatch{Src: "web-server"}}
		}, "static nat requires translate.address"},
		{"nat64 with address", func(p *Policy) {
			p.NATRules[0] = NATRule{ID: "7a2e3d4f-9999-4b6c-8d9e-0123456789ab", Name: "n64", Type: NAT64,
				Translate: NATTranslate{Pool: "snat-pool", Address: "1.2.3.4"}}
		}, "nat64 must not set translate.address"},
		{"nat64 v6 pool", func(p *Policy) {
			p.NATRules[0] = NATRule{ID: "7a2e3d4f-9999-4b6c-8d9e-0123456789ab", Name: "n64", Type: NAT64,
				Translate: NATTranslate{Pool: "lan-net"}}
		}, "must contain only IPv4"},
		{"bad default action", func(p *Policy) { p.Defaults.InterZoneAction = "" }, "defaults.inter_zone_action"},
		{"wrong schema version", func(p *Policy) { p.SchemaVersion = 7 }, "schema_version 7 is not supported"},
		{"no zones", func(p *Policy) { p.Zones = nil }, "at least one zone is required"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			err := mutate(t, tc.mut)
			if err == nil {
				t.Fatalf("expected validation error containing %q, got nil", tc.expect)
			}
			var ve *ValidationError
			if !errors.As(err, &ve) {
				t.Fatalf("expected *ValidationError, got %T", err)
			}
			if !strings.Contains(err.Error(), tc.expect) {
				t.Fatalf("error does not contain %q:\n%v", tc.expect, err)
			}
		})
	}
}

func TestValidateReportsAllProblems(t *testing.T) {
	err := mutate(t, func(p *Policy) {
		p.Rules[0].Action = "permit"
		p.Rules[1].From = []string{"guest"}
		p.AddressObjects[0].Values = []string{"bad"}
	})
	var ve *ValidationError
	if !errors.As(err, &ve) {
		t.Fatalf("expected *ValidationError, got %v", err)
	}
	if len(ve.Problems) < 3 {
		t.Fatalf("expected at least 3 problems, got %d: %v", len(ve.Problems), ve.Problems)
	}
	if len(ve.Unwrap()) != len(ve.Problems) {
		t.Fatal("Unwrap must expose one error per problem")
	}
}

func TestParsePorts(t *testing.T) {
	cases := []struct {
		spec string
		want []PortRange
		err  bool
	}{
		{"80", []PortRange{{80, 80}}, false},
		{" 80 , 443 ", []PortRange{{80, 80}, {443, 443}}, false},
		{"1000-2000,1500-2500", []PortRange{{1000, 2500}}, false},
		{"81,80", []PortRange{{80, 81}}, false},
		{"1-65535", []PortRange{{1, 65535}}, false},
		{"", nil, true},
		{"80,", nil, true},
		{"abc", nil, true},
		{"0", nil, true},
		{"65536", nil, true},
		{"20-10", nil, true},
	}
	for _, tc := range cases {
		got, err := ParsePorts(tc.spec)
		if tc.err {
			if err == nil {
				t.Errorf("%q: expected error, got %v", tc.spec, got)
			}
			continue
		}
		if err != nil {
			t.Errorf("%q: unexpected error %v", tc.spec, err)
			continue
		}
		if !reflect.DeepEqual(got, tc.want) {
			t.Errorf("%q: got %v want %v", tc.spec, got, tc.want)
		}
	}
}

func TestSchemaEmbeddedAndCurrent(t *testing.T) {
	var embedded map[string]any
	if err := json.Unmarshal(Schema(), &embedded); err != nil {
		t.Fatalf("embedded schema is not JSON: %v", err)
	}
	if embedded["$id"] != SchemaID {
		t.Fatalf("embedded schema $id = %v, want %s", embedded["$id"], SchemaID)
	}
	gen, err := json.Marshal(GenerateSchema())
	if err != nil {
		t.Fatal(err)
	}
	var generated map[string]any
	if err := json.Unmarshal(gen, &generated); err != nil {
		t.Fatal(err)
	}
	if !reflect.DeepEqual(embedded, generated) {
		t.Fatal("committed schema/policy.schema.json is stale; run `make schema`")
	}
	// Spot-check that struct tags made it into the schema.
	s := string(gen)
	for _, want := range []string{`"schema_version"`, `"nat_rules"`, `"inter_zone_action"`, `"rate_limit_kbps"`, `"format":"uuid"`} {
		if !strings.Contains(s, want) {
			t.Errorf("schema missing %s", want)
		}
	}
}

func TestSessionTimeoutsResolved(t *testing.T) {
	var none *SessionTimeouts
	if got := none.Resolved(); got != (SessionTimeouts{7440, 240, 120, 60}) {
		t.Fatalf("defaults = %+v", got)
	}
	if got := (&SessionTimeouts{UDP: 60}).Resolved(); got != (SessionTimeouts{7440, 240, 60, 60}) {
		t.Fatalf("partial = %+v", got)
	}
}
