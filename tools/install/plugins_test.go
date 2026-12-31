package install_test

import (
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strings"
	"testing"
)

// pluginOf maps each VPP binding the agent imports (agent/internal/vppapi/<name>) to the VPP
// plugin that serves it. "" is VPP itself (vlib, vnet) or a types-only package. A binding the
// agent starts to import must be added here, so its plugin is enabled where the appliance runs.
var pluginOf = map[string]string{
	"acl": "acl_plugin.so", "det44": "det44_plugin.so", "dhcp": "dhcp_plugin.so",
	"flowprobe": "flowprobe_plugin.so", "gdpi": "gdpi_plugin.so", "gfw": "gfw_plugin.so",
	"gshape": "gshape_plugin.so", "gsteer": "gsteer_plugin.so", "ikev2": "ikev2_plugin.so",
	"ipip": "ipip_plugin.so", "lacp": "lacp_plugin.so", "lcp": "linux_cp_plugin.so",
	"lldp": "lldp_plugin.so", "memif": "memif_plugin.so", "mss_clamp": "mss_clamp_plugin.so",
	"nat44_ed": "nat_plugin.so", "nat64": "nat64_plugin.so", "policer": "policer_plugin.so",
	"pppoe": "pppoe_plugin.so", "tapv2": "tap_plugin.so", "urpf": "urpf_plugin.so",
	"vrrp": "vrrp_plugin.so", "wireguard": "wireguard_plugin.so", "npt66": "npt66_plugin.so",
	// af_packet attaches the dev and lab hosts' veths; an installed appliance uses DPDK or AF_XDP.
	"af_packet": "", "af_xdp": "af_xdp_plugin.so",
	"bond": "", "dhcp6_ia_na_client_cp": "", "dhcp6_pd_client_cp": "", "feature": "", "fib": "", "interface": "",
	"ip": "", "ip6_nd": "", "ipfix_export": "", "ip_neighbor": "", "ipsec": "", "l2": "", "memclnt": "",
	"rd_cp": "", "span": "", "vlib": "", "vpe": "",
	"acl_types": "", "ethernet_types": "", "fib_types": "", "ikev2_types": "", "interface_types": "",
	"ip_types": "", "ipsec_types": "", "mfib_types": "", "nat_types": "", "policer_types": "",
	"tunnel_types": "", "vpe_types": "",
}

// TestInstallerEnablesAgentPlugins checks that the installer's VPP startup.conf enables every
// plugin the agent drives. It once lacked vrrp, det44 and lldp: HA, CGNAT and LLDP worked on
// the dev VPP (which enables them) and on no installed appliance (lab, 2026-12-26).
func TestInstallerEnablesAgentPlugins(t *testing.T) {
	root := filepath.Join("..", "..")
	imp := regexp.MustCompile(`"github.com/gencore/ngfw/agent/internal/vppapi/([a-z0-9_]+)"`)
	used := map[string]bool{}
	err := filepath.WalkDir(filepath.Join(root, "agent"), func(p string, d os.DirEntry, err error) error {
		if err != nil {
			return err
		}
		if d.IsDir() && strings.HasSuffix(p, filepath.Join("internal", "vppapi")) {
			return filepath.SkipDir // the bindings import one another
		}
		if d.IsDir() || !strings.HasSuffix(p, ".go") || strings.HasSuffix(p, "_test.go") {
			return nil
		}
		b, err := os.ReadFile(p)
		if err != nil {
			return err
		}
		for _, m := range imp.FindAllStringSubmatch(string(b), -1) {
			used[m[1]] = true
		}
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
	if len(used) < 20 {
		t.Fatalf("found only %d VPP bindings in the agent: %v", len(used), used)
	}
	b, err := os.ReadFile(filepath.Join(root, "tools", "install", "install.sh"))
	if err != nil {
		t.Fatal(err)
	}
	enabled := map[string]bool{}
	for _, m := range regexp.MustCompile(`plugin ([a-z0-9_]+\.so) \{ enable \}`).FindAllStringSubmatch(string(b), -1) {
		enabled[m[1]] = true
	}
	names := make([]string, 0, len(used))
	for n := range used {
		names = append(names, n)
	}
	sort.Strings(names)
	for _, n := range names {
		plugin, known := pluginOf[n]
		switch {
		case !known:
			t.Errorf("the agent imports the VPP binding %q: add it to pluginOf with its plugin (or \"\" for VPP itself)", n)
		case plugin != "" && !enabled[plugin]:
			t.Errorf("the agent drives %s (binding %q), but install.sh does not enable it", plugin, n)
		}
	}
}
