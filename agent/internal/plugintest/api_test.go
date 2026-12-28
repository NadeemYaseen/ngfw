package plugintest

import (
	"encoding/binary"
	"errors"
	"os"
	"strings"
	"testing"
	"time"

	"go.fd.io/govpp/adapter/socketclient"
	"go.fd.io/govpp/api"
	"go.fd.io/govpp/core"

	"github.com/gencore/ngfw/agent/internal/vppapi/gdpi"
	"github.com/gencore/ngfw/agent/internal/vppapi/gfw"
	"github.com/gencore/ngfw/agent/internal/vppapi/gshape"
	"github.com/gencore/ngfw/agent/internal/vppapi/gsteer"
	"github.com/gencore/ngfw/agent/internal/vppapi/interface_types"
	"github.com/gencore/ngfw/agent/internal/vppapi/ip_types"
	"github.com/gencore/ngfw/agent/internal/vppapi/memclnt"
)

// vppChannel connects to the disposable VPP named by GENCORE_VPP_SOCKET, or skips.
func vppChannel(t *testing.T) api.Channel {
	t.Helper()
	sock := os.Getenv("GENCORE_VPP_SOCKET")
	if sock == "" {
		t.Skip("GENCORE_VPP_SOCKET not set (tools/vpp-dev/vpp-dev.sh starts a disposable VPP)")
	}
	conn, err := core.Connect(socketclient.NewVppClient(sock))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(conn.Disconnect)
	ch, err := conn.NewAPIChannel()
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(ch.Close)
	ch.SetReplyTimeout(3 * time.Second)
	return ch
}

// alive fails the test unless VPP still answers.
func alive(t *testing.T, ch api.Channel, after string) {
	t.Helper()
	if err := ch.SendRequest(&memclnt.ControlPing{}).ReceiveReply(&memclnt.ControlPingReply{}); err != nil {
		t.Fatalf("VPP does not answer after %s: %v", after, err)
	}
}

const badIndex = 999999 // no such interface, ACL, rule or class

// TestPluginAPITruncated: a message whose count or string length claims more than it carries
// is never handed to a plugin handler: VPP drops it (no reply) or refuses it, and keeps
// running. The handlers read counts as given, so this check in VPP's API layer is what keeps
// them in bounds; a VPP upgrade that lost it would fail here.
func TestPluginAPITruncated(t *testing.T) {
	ch := vppChannel(t)
	type tc struct {
		name   string
		msg    api.Message
		fixed  int // bytes of fixed fields before the count
		width  int // the count's size: 1 or 4
		count  uint32
		filler int // bytes after the count (less than the count claims)
	}
	cases := []tc{
		{"gdpi_app_policy_set", &gdpi.GdpiAppPolicySet{}, 5, 4, 1 << 20, 8},
		{"gdpi_ips_policy_set", &gdpi.GdpiIpsPolicySet{}, 10, 4, 1 << 30, 1},
		{"gdpi_ips_policy_set_v2", &gdpi.GdpiIpsPolicySetV2{}, 10, 4, 0xffffffff, 2},
		{"gdpi_qos_acl_set", &gdpi.GdpiQosACLSet{}, 4, 4, 1 << 24, 2},
		{"gdpi_qos_users_set", &gdpi.GdpiQosUsersSet{}, 0, 4, 1 << 24, 8},
		{"gdpi_queue_table_set", &gdpi.GdpiQueueTableSet{}, 0, 4, 1 << 24, 7},
		{"gdpi_wan_links_set", &gdpi.GdpiWanLinksSet{}, 0, 1, 200, 12},
		{"gdpi_wan_route_set", &gdpi.GdpiWanRouteSet{}, 4, 4, 1 << 20, 5},
		{"gfw_deny_log_interface_set", &gfw.GfwDenyLogInterfaceSet{}, 10, 4, 1 << 28, 4},
		// Strings: a u32 length, then the bytes.
		{"gdpi_app_rule_set apps", &gdpi.GdpiAppRuleSet{}, 70, 4, 1 << 30, 10},
		{"gdpi_ips_bypass_set apps", &gdpi.GdpiIpsBypassSet{}, 9, 4, 0x7fffffff, 3},
		{"gdpi_url_db_load path", &gdpi.GdpiURLDbLoad{}, 8, 4, 1 << 20, 4},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			body := make([]byte, c.fixed+c.width+c.filler)
			if c.width == 1 {
				body[c.fixed] = byte(c.count)
			} else {
				binary.BigEndian.PutUint32(body[c.fixed:], c.count)
			}
			// Answered at all, it can only be refused; GoVPP reports a reply of another type, or
			// none, as an error too.
			err := ch.SendRequest(&Raw{Message: c.msg, Body: body}).ReceiveReply(&memclnt.ControlPingReply{})
			if err == nil {
				t.Fatalf("a truncated %s was answered as accepted", c.name)
			}
			alive(t, ch, c.name)
		})
	}
}

// TestPluginAPIBadArguments: arguments the agent never sends are refused with an error and
// leave the plugin's state as it was.
func TestPluginAPIBadArguments(t *testing.T) {
	ch := vppChannel(t)
	type tc struct {
		name string
		req  api.Message
		rep  api.Message
	}
	var (
		enRep    gdpi.GdpiEnableDisableReply
		ruleRep  gdpi.GdpiAppRuleSetReply
		polRep   gdpi.GdpiAppPolicySetReply
		ipsRep   gdpi.GdpiIpsPolicySetV2Reply
		qcRep    gdpi.GdpiQosClassSetReply
		qtRep    gdpi.GdpiQueueTableSetReply
		wanRep   gdpi.GdpiWanLinksSetReply
		byRep    gdpi.GdpiIpsBypassSetReply
		capRep   gdpi.GdpiCaptureProfileSetReply
		urlRep   gdpi.GdpiURLDbLoadReply
		gfwRep   gfw.GfwDenyLogInterfaceSetReply
		stRep    gsteer.GsteerInterfaceSetReply
		trRep    gsteer.GsteerTransportSetReply
		shapeRep gshape.GshapeShaperSetReply
	)
	bad := interface_types.InterfaceIndex(badIndex)
	cases := []tc{
		{"gdpi enable on no interface", &gdpi.GdpiEnableDisable{SwIfIndex: bad, Enable: true}, &enRep},
		{"gdpi rule index out of range", &gdpi.GdpiAppRuleSet{RuleIndex: 0xffffffff, IsAdd: true, Apps: "TLS"}, &ruleRep},
		{"gdpi rule naming no application", &gdpi.GdpiAppRuleSet{RuleIndex: 1, IsAdd: true, Apps: ""}, &ruleRep},
		{"gdpi rule naming an unknown application", &gdpi.GdpiAppRuleSet{RuleIndex: 1, IsAdd: true, Apps: "NoSuchApp,cat:NoSuchCategory"}, &ruleRep},
		{"gdpi rule with a bad URL category", &gdpi.GdpiAppRuleSet{RuleIndex: 1, IsAdd: true, Apps: "web:" + strings.Repeat("x", 300)}, &ruleRep},
		{"gdpi app policy on no interface", &gdpi.GdpiAppPolicySet{SwIfIndex: bad, Segments: []gdpi.GdpiSegment{{ACLIndex: 0}}}, &polRep},
		{"gdpi app policy with no such ACL", &gdpi.GdpiAppPolicySet{SwIfIndex: 0, Segments: []gdpi.GdpiSegment{{ACLIndex: badIndex, RuleIndex: ^uint32(0)}}}, &polRep},
		{"gdpi IPS policy with no such ACL", &gdpi.GdpiIpsPolicySetV2{SwIfIndex: 0, IsAdd: true, ACLIndex: badIndex, Entries: []gdpi.GdpiIpsEntry{{Mode: 1, Profile: 255}}}, &ipsRep},
		{"gdpi QoS class index out of range", &gdpi.GdpiQosClassSet{Index: badIndex, IsAdd: true, UploadKbps: 1000}, &qcRep},
		{"gdpi QoS class with DSCP 64", &gdpi.GdpiQosClassSet{Index: 1, IsAdd: true, Dscp: 64}, &qcRep},
		{"gdpi queue with prefix length 33", &gdpi.GdpiQueueTableSet{Entries: []gdpi.GdpiQueueEntry{{Prefix: ip4(10), Len: 33, ClassIndex: 0}}}, &qtRep},
		{"gdpi queue with IPv6 prefix length 129", &gdpi.GdpiQueueTableSet{Entries: []gdpi.GdpiQueueEntry{{Prefix: ip_types.Address{Af: ip_types.ADDRESS_IP6, Un: ip_types.AddressUnionIP6(ip_types.IP6Address{0xfd})}, Len: 129, ClassIndex: 0}}}, &qtRep},
		{"gdpi queue naming no class", &gdpi.GdpiQueueTableSet{Entries: []gdpi.GdpiQueueEntry{{Prefix: ip4(10), Len: 8, ClassIndex: 60000}}}, &qtRep},
		{"gdpi queue MAC naming no class", &gdpi.GdpiQueueTableSet{Entries: []gdpi.GdpiQueueEntry{{IsMac: true, Mac: [6]byte{2, 0, 0, 0, 0, 1}, ClassIndex: 60000}}}, &qtRep},
		{"gdpi WAN link in no table", &gdpi.GdpiWanLinksSet{Links: []gdpi.GdpiWanLink{{TableID: badIndex, SwIfIndex: 0, Weight: 1, Tier: 1}}}, &wanRep},
		{"gdpi WAN link of weight 0", &gdpi.GdpiWanLinksSet{Links: []gdpi.GdpiWanLink{{TableID: 0, SwIfIndex: 0, Weight: 0, Tier: 1}}}, &wanRep},
		{"gdpi too many WAN links", &gdpi.GdpiWanLinksSet{Links: make([]gdpi.GdpiWanLink, 255)}, &wanRep},
		{"gdpi bypass of profile 64", &gdpi.GdpiIpsBypassSet{Profile: 64, Bytes: 1}, &byRep},
		{"gdpi bypass naming a URL category", &gdpi.GdpiIpsBypassSet{Profile: 1, Apps: "web:gambling"}, &byRep},
		{"gdpi capture profile 64", &gdpi.GdpiCaptureProfileSet{Index: 64, IsAdd: true, Snaplen: 128}, &capRep},
		{"gdpi capture snaplen 10", &gdpi.GdpiCaptureProfileSet{Index: 1, IsAdd: true, Snaplen: 10}, &capRep},
		{"gdpi URL database that does not exist", &gdpi.GdpiURLDbLoad{ID: 7, Path: "/nonexistent/url-categories.db"}, &urlRep},
		{"gdpi URL database that is not one", &gdpi.GdpiURLDbLoad{ID: 7, Path: "/etc/vpp/startup.conf"}, &urlRep},
		{"gfw deny log on no interface", &gfw.GfwDenyLogInterfaceSet{SwIfIndex: bad, IsAdd: true}, &gfwRep},
		{"gsteer on no interface", &gsteer.GsteerInterfaceSet{SwIfIndex: bad, Mode: gsteer.GSTEER_API_MODE_COPY}, &stRep},
		{"gsteer mode 9", &gsteer.GsteerInterfaceSet{SwIfIndex: 0, Mode: 9}, &stRep},
		{"gsteer transport on one interface only", &gsteer.GsteerTransportSet{TxSwIfIndex: 0, RxSwIfIndex: ^interface_types.InterfaceIndex(0)}, &trRep},
		{"gsteer transport on no interfaces", &gsteer.GsteerTransportSet{TxSwIfIndex: bad, RxSwIfIndex: bad}, &trRep},
		{"gshape on no interface", &gshape.GshapeShaperSet{IsAdd: true, SwIfIndex: bad, RateKbps: 1000}, &shapeRep},
		{"gshape direction 7", &gshape.GshapeShaperSet{IsAdd: true, SwIfIndex: 0, Direction: 7, RateKbps: 1000}, &shapeRep},
		{"gshape rate 0", &gshape.GshapeShaperSet{IsAdd: true, SwIfIndex: 0, RateKbps: 0}, &shapeRep},
	}
	var before gdpi.GdpiURLDbGetReply
	if err := ch.SendRequest(&gdpi.GdpiURLDbGet{}).ReceiveReply(&before); err != nil {
		t.Fatal(err)
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			err := ch.SendRequest(c.req).ReceiveReply(c.rep)
			var refused api.VPPApiError // a non-zero retval
			switch {
			case errors.As(err, &refused):
			case err != nil:
				t.Fatalf("no answer: %v", err)
			default:
				t.Fatal("accepted")
			}
			alive(t, ch, c.name)
		})
	}
	// A refused database leaves the loaded one in place.
	var after gdpi.GdpiURLDbGetReply
	if err := ch.SendRequest(&gdpi.GdpiURLDbGet{}).ReceiveReply(&after); err != nil || after != before {
		t.Fatalf("URL database changed by refused loads: %+v -> %+v (%v)", before, after, err)
	}
	// Nothing refused was installed.
	reqCtx := ch.SendMultiRequest(&gdpi.GdpiAppRuleDump{})
	for {
		var d gdpi.GdpiAppRuleDetails
		last, err := reqCtx.ReceiveReply(&d)
		if err != nil {
			t.Fatal(err)
		}
		if last {
			break
		}
		if d.RuleIndex == 1 || d.RuleIndex == 0xffffffff {
			t.Fatalf("refused rule installed: %+v", d)
		}
	}
}

// TestPluginAPIRepliesZeroed: fields a reply does not set are zero, not what the message
// buffer held before (VPP's REPLY_MACRO2 does not clear it; the plugins use the _ZERO form).
func TestPluginAPIRepliesZeroed(t *testing.T) {
	ch := vppChannel(t)
	var unload gdpi.GdpiURLDbLoadReply
	if err := ch.SendRequest(&gdpi.GdpiURLDbLoad{}).ReceiveReply(&unload); err != nil {
		t.Fatal(err)
	}
	for i := 0; i < 20; i++ {
		// Dirty the reply buffers with other replies first.
		var st gsteer.GsteerStateGetReply
		if err := ch.SendRequest(&gsteer.GsteerStateGet{}).ReceiveReply(&st); err != nil {
			t.Fatal(err)
		}
		var db gdpi.GdpiURLDbGetReply
		if err := ch.SendRequest(&gdpi.GdpiURLDbGet{}).ReceiveReply(&db); err != nil {
			t.Fatal(err)
		}
		if db != (gdpi.GdpiURLDbGetReply{}) {
			t.Fatalf("no database loaded, but the reply says %+v", db)
		}
		var fb gdpi.GdpiFlowBlockReply
		if err := ch.SendRequest(&gdpi.GdpiFlowBlock{Proto: 6, SrcPort: 1, DstPort: 2}).ReceiveReply(&fb); err != nil {
			t.Fatal(err)
		}
		if fb.Found || fb.Blocked {
			t.Fatalf("no such flow, but the reply says %+v", fb)
		}
		var cf gdpi.GdpiCaptureFlowReply
		if err := ch.SendRequest(&gdpi.GdpiCaptureFlow{Proto: 6, SrcPort: 1, DstPort: 2}).ReceiveReply(&cf); err != nil {
			t.Fatal(err)
		}
		if cf != (gdpi.GdpiCaptureFlowReply{}) {
			t.Fatalf("no such flow, but the reply says %+v", cf)
		}
	}
}

// ip4 is an IPv4 API address with first byte a.
func ip4(a byte) ip_types.Address {
	return ip_types.Address{Af: ip_types.ADDRESS_IP4, Un: ip_types.AddressUnionIP4(ip_types.IP4Address{a})}
}
