package install_test

import (
	"bufio"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"strings"
	"testing"
)

// unitKeys returns the [Service] keys of a unit file (every value of a repeated key).
func unitKeys(t *testing.T, path string) map[string][]string {
	t.Helper()
	f, err := os.Open(path)
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()
	keys := map[string][]string{}
	section := ""
	sc := bufio.NewScanner(f)
	for sc.Scan() {
		l := strings.TrimSpace(sc.Text())
		switch {
		case l == "" || strings.HasPrefix(l, "#"):
		case strings.HasPrefix(l, "["):
			section = l
		case section == "[Service]":
			if k, v, ok := strings.Cut(l, "="); ok {
				keys[k] = append(keys[k], v)
			}
		}
	}
	if err := sc.Err(); err != nil {
		t.Fatal(err)
	}
	return keys
}

// TestDynamicUserUnits checks the units that run as a systemd dynamic user against what the
// installer sets up (found on the lab appliance, 2026-12-24: gencore-portal.service never
// started):
//   - the user's name (User=, else the unit's name) must not be a group static-setup.sh
//     creates: systemd then refuses the dynamic user ("User or group with specified name
//     already exists", status 217/USER);
//   - such a process cannot read under /etc/gencore (0750 root, install.sh), so a file there
//     must come in by LoadCredential=.
func TestDynamicUserUnits(t *testing.T) {
	setup, err := os.ReadFile("static-setup.sh")
	if err != nil {
		t.Fatal(err)
	}
	groups := map[string]bool{}
	for _, m := range regexp.MustCompile(`groupadd(?:\s+--?[a-z-]+)*\s+([a-z][a-z0-9_-]*)`).FindAllStringSubmatch(string(setup), -1) {
		groups[m[1]] = true
	}
	if !groups["gencore-portal"] {
		t.Fatalf("static-setup.sh no longer creates group gencore-portal (found %v): update the test", groups)
	}
	units, err := filepath.Glob("units/*.service")
	if err != nil || len(units) == 0 {
		t.Fatalf("no units: %v", err)
	}
	checked := 0
	for _, u := range units {
		k := unitKeys(t, u)
		if len(k["DynamicUser"]) == 0 || k["DynamicUser"][0] != "yes" {
			continue
		}
		checked++
		user := strings.TrimSuffix(filepath.Base(u), ".service")
		if v := k["User"]; len(v) > 0 {
			user = v[len(v)-1]
		}
		if groups[user] {
			t.Errorf("%s: dynamic user %q is also a static group of static-setup.sh: systemd refuses to start it", u, user)
		}
		for _, cmd := range append(k["ExecStart"], k["ExecStartPre"]...) {
			if strings.Contains(cmd, "/etc/gencore/") {
				t.Errorf("%s: %q reads under /etc/gencore (0750 root), which a dynamic user cannot: use LoadCredential=", u, cmd)
			}
		}
		for _, c := range k["LoadCredential"] {
			if _, src, ok := strings.Cut(c, ":"); !ok || !strings.HasPrefix(src, "/") {
				t.Errorf("%s: LoadCredential=%s has no absolute source path", u, c)
			}
		}
	}
	if checked == 0 {
		t.Fatal("no unit with DynamicUser=yes: update the test")
	}
}

// TestAgentSurvivesVPPRestart: the agent unit must not stop when VPP does (QA-05 chaos test on
// the lab, 2026-12-24). With Requires=vpp.service, systemd's automatic restart of a crashed VPP
// stopped and restarted the agent with it: every API session was lost (sessions live in the
// agent's memory), the event stream dropped before it could report vpp.state, and the agent's
// own reconnect and reprogramming of VPP never ran. The agent reconnects to VPP by itself.
func TestAgentSurvivesVPPRestart(t *testing.T) {
	for _, path := range []string{"units/gencore-agent.service", "units/gencore-capd.service"} {
		b, err := os.ReadFile(path)
		if err != nil {
			t.Fatal(err)
		}
		for _, l := range strings.Split(string(b), "\n") {
			k, v, ok := strings.Cut(strings.TrimSpace(l), "=")
			if !ok || strings.HasPrefix(k, "#") {
				continue
			}
			switch k {
			case "Requires", "BindsTo", "PartOf", "Requisite":
				if strings.Contains(v, "vpp.service") {
					t.Errorf("%s: %s=%s stops the service whenever VPP restarts; use Wants=", path, k, v)
				}
			}
		}
	}
}

// TestNetnsEnginesRestart runs static-setup.sh's loop that writes the data-plane namespace
// drop-ins (into a temporary directory) and checks that the DHCP servers and the resolver are
// restarted after a crash. Found by the QA-05 chaos test on the lab, 2026-12-24: Debian's
// kea-dhcp4-server.service has no Restart=, so a DHCP server killed with SIGKILL stayed dead.
func TestNetnsEnginesRestart(t *testing.T) {
	b, err := os.ReadFile("static-setup.sh")
	if err != nil {
		t.Fatal(err)
	}
	s := string(b)
	start := strings.Index(s, "for u in kea-dhcp4-server")
	if start < 0 {
		t.Fatal("static-setup.sh: the namespace drop-in loop is gone: update the test")
	}
	end := strings.Index(s[start:], "\ndone\n")
	if end < 0 {
		t.Fatal("static-setup.sh: end of the namespace drop-in loop not found")
	}
	dir := t.TempDir()
	loop := strings.ReplaceAll(s[start:start+end+len("\ndone\n")], "/etc/systemd/system", dir)
	cmd := exec.Command("bash", "-euo", "pipefail", "-c", "disable() { :; }\n"+loop)
	if out, err := cmd.CombinedOutput(); err != nil {
		t.Fatalf("loop: %v: %s", err, out)
	}
	for _, u := range []string{"kea-dhcp4-server", "kea-dhcp6-server", "unbound"} {
		keys := unitKeys(t, filepath.Join(dir, u+".service.d", "10-gencore-netns.conf"))
		if r := keys["Restart"]; len(r) == 0 || r[len(r)-1] != "on-failure" {
			t.Errorf("%s: Restart=%v, want on-failure", u, r)
		}
		if ns := keys["NetworkNamespacePath"]; len(ns) == 0 {
			t.Errorf("%s: no NetworkNamespacePath", u)
		}
	}
}

// TestAgentUnitHardening pins OS-06 step A (ADR-0069): the agent's bounding set is the measured
// one (tools/lab/cap-trace.sh) and widening it is a reviewed change of this test; the ESP update
// keeps /efi writable under ProtectSystem.
func TestAgentUnitHardening(t *testing.T) {
	k := unitKeys(t, "units/gencore-agent.service")
	want := "CAP_CHOWN CAP_DAC_OVERRIDE CAP_DAC_READ_SEARCH CAP_FOWNER CAP_KILL CAP_NET_ADMIN CAP_NET_BIND_SERVICE CAP_NET_RAW CAP_SETGID CAP_SETUID CAP_SYS_ADMIN"
	if got := strings.Join(k["CapabilityBoundingSet"], " "); got != want {
		t.Fatalf("CapabilityBoundingSet=%s, want %s (measure again with tools/lab/cap-trace.sh)", got, want)
	}
	for _, kv := range []string{"ProtectSystem=yes", "ReadWritePaths=-/efi", "ProtectHome=yes", "ProtectKernelModules=yes",
		"ProtectKernelLogs=yes", "ProtectClock=yes", "RestrictSUIDSGID=yes", "LockPersonality=yes", "SystemCallArchitectures=native"} {
		key, val, _ := strings.Cut(kv, "=")
		if got := k[key]; len(got) != 1 || got[0] != val {
			t.Errorf("%s: %v, want %s", key, got, val)
		}
	}
	// MemoryDenyWriteExecute stays off: suricata -T, which the agent runs, uses PCRE2's JIT.
	if _, ok := k["MemoryDenyWriteExecute"]; ok {
		t.Error("MemoryDenyWriteExecute breaks suricata -T (PCRE2 JIT)")
	}
}

// privd (OS-06 step B, ADR-0158) writes engine files, runs systemctl (B1) and opens sockets in
// the data-plane namespace (B2); @chown allowed (the engines' groups; denying @privileged
// denied it). IPAddressDeny would follow the sockets it passes, so it is absent.
func TestPrivdUnitHardening(t *testing.T) {
	k := unitKeys(t, "units/gencore-privd.service")
	if got := strings.Join(k["CapabilityBoundingSet"], " "); got != "CAP_CHOWN CAP_DAC_OVERRIDE CAP_FOWNER CAP_NET_ADMIN CAP_NET_RAW CAP_SYS_ADMIN" {
		t.Fatalf("CapabilityBoundingSet=%s", got)
	}
	for _, kv := range []string{"NoNewPrivileges=yes", "ProtectSystem=yes", "ProtectHome=yes", "DevicePolicy=closed",
		"DeviceAllow=/dev/net/tun rw", "ReadWritePaths=/proc/sys/net", "RestrictAddressFamilies=AF_UNIX AF_INET AF_INET6 AF_NETLINK", "RestrictNamespaces=net", "MemoryDenyWriteExecute=yes", "SystemCallArchitectures=native"} {
		key, val, _ := strings.Cut(kv, "=")
		if got := k[key]; len(got) != 1 || got[0] != val {
			t.Errorf("%s: %v, want %s", key, got, val)
		}
	}
	if _, ok := k["IPAddressDeny"]; ok {
		t.Error("IPAddressDeny would apply to the sockets privd passes to the agent")
	}
	filters := strings.Join(k["SystemCallFilter"], "\n")
	if !strings.Contains(filters, "@chown") || strings.Contains(filters, "@privileged") {
		t.Errorf("SystemCallFilter must allow @chown and not deny @privileged: %s", filters)
	}
	if ex := k["ExecStart"]; len(ex) != 1 || !strings.HasSuffix(ex[0], "gencore-agent privd -config /etc/gencore/agent.json") {
		t.Errorf("ExecStart=%v", ex)
	}
}

// The agent without root (OS-06 B4, ADR-0165): its own user, only the API's port. The empty
// CapabilityBoundingSet= comes first, so the unit's root set does not stay in force.
func TestAgentPrivsepDropIn(t *testing.T) {
	k := unitKeys(t, "units/gencore-agent-privsep.conf")
	if got := k["CapabilityBoundingSet"]; len(got) != 2 || got[0] != "" || got[1] != "CAP_NET_BIND_SERVICE" {
		t.Fatalf("CapabilityBoundingSet: %q, want reset then CAP_NET_BIND_SERVICE", got)
	}
	for _, kv := range []string{"User=gencore-agent", "Group=gencore-agent", "AmbientCapabilities=CAP_NET_BIND_SERVICE", "NoNewPrivileges=yes"} {
		key, val, _ := strings.Cut(kv, "=")
		if got := k[key]; len(got) != 1 || got[0] != val {
			t.Errorf("%s: %v, want %s", key, got, val)
		}
	}
	// capd runs as the same user, which owns the captures (and reads gdpi's rings through vpp).
	c := unitKeys(t, "units/gencore-capd.service")
	if got := c["User"]; len(got) != 1 || got[0] != "gencore-agent" {
		t.Errorf("capd User=%v, want gencore-agent", got)
	}
	if got := c["SupplementaryGroups"]; len(got) != 1 || got[0] != "vpp" {
		t.Errorf("capd SupplementaryGroups=%v, want vpp", got)
	}
}

// Suricata's sandbox (SEC-08): the capabilities measured with tools/lab/cap-trace.sh and
// TestLiveIPSSuricata, the namespace joined by systemd (not ip netns exec, which needs
// CAP_SYS_ADMIN), and the start-up steps outside the sandbox.
func TestSuricataUnitHardening(t *testing.T) {
	k := unitKeys(t, "../../engines/suricata/gencore-suricata.service")
	if got := strings.Join(k["CapabilityBoundingSet"], " "); got != "CAP_NET_ADMIN CAP_NET_RAW CAP_DAC_OVERRIDE CAP_DAC_READ_SEARCH" {
		t.Fatalf("CapabilityBoundingSet=%s (measure again with CAPTRACE_UNIT=gencore-suricata.service tools/lab/cap-trace.sh)", got)
	}
	for _, kv := range []string{"NoNewPrivileges=yes", "ProtectSystem=strict", "PrivateDevices=yes", "ProtectKernelTunables=yes",
		"RestrictNamespaces=yes", "NetworkNamespacePath=/run/netns/dataplane", "SystemCallArchitectures=native",
		"RestrictAddressFamilies=AF_UNIX AF_PACKET AF_NETLINK AF_INET AF_INET6"} {
		key, val, _ := strings.Cut(kv, "=")
		if got := k[key]; len(got) != 1 || got[0] != val {
			t.Errorf("%s: %v, want %s", key, got, val)
		}
	}
	if s := k["ExecStart"]; len(s) != 1 || strings.Contains(s[0], "netns exec") {
		t.Errorf("ExecStart=%v: systemd joins the namespace", s)
	}
	for _, pre := range k["ExecStartPre"] {
		if !strings.HasPrefix(pre, "+") {
			t.Errorf("ExecStartPre=%s runs inside the sandbox; the start-up steps need \"+\"", pre)
		}
	}
	// PCRE2's JIT and Vectorscan generate code.
	if _, ok := k["MemoryDenyWriteExecute"]; ok {
		t.Error("MemoryDenyWriteExecute breaks PCRE2's JIT and Vectorscan")
	}
}

// TestWritablePathsExistOrAreOptional: systemd sets a unit's mount namespace up before each
// process, ExecStartPre= steps included, and a ReadWritePaths= entry that does not exist fails
// the start. Paths created at runtime (by the unit's own ExecStartPre=, the agent or the
// installer) must carry "-"; only paths every system has may go without (0.0.3's fresh install
// failed on Suricata's MPM cache, which only an upgrade from 0.0.2 already had). A directory
// the service must write should rather be its StateDirectory=, which systemd creates.
func TestWritablePathsExistOrAreOptional(t *testing.T) {
	always := map[string]bool{"/proc/sys/net": true}
	units, _ := filepath.Glob("units/*.service")
	units = append(units, "../../engines/suricata/gencore-suricata.service")
	for _, u := range units {
		for _, v := range unitKeys(t, u)["ReadWritePaths"] {
			for _, p := range strings.Fields(v) {
				if !strings.HasPrefix(p, "-") && !always[p] && !installerCreates(t, p) {
					t.Errorf("%s: ReadWritePaths=%s may not exist when the unit starts: prefix it with \"-\"", u, p)
				}
			}
		}
	}
}

// installerCreates reports whether install.sh makes the directory before starting services.
func installerCreates(t *testing.T, dir string) bool {
	t.Helper()
	b, err := os.ReadFile("install.sh")
	if err != nil {
		t.Fatal(err)
	}
	for _, l := range strings.Split(string(b), "\n") {
		if (strings.Contains(l, "install -d") || strings.Contains(l, "mkdir -p")) && strings.Contains(l, " "+dir) {
			return true
		}
	}
	return false
}
