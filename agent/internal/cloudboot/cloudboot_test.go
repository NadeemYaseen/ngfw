package cloudboot

import (
	"bytes"
	"compress/gzip"
	"context"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

// fakeSysfs makes root/sys/class/net/<name> for each port: a PCI NIC, or a virtio one whose PCI
// function is its device's parent.
func fakeSysfs(t *testing.T, ports map[string][3]string) string {
	t.Helper()
	root := t.TempDir()
	bus := filepath.Join(root, "sys/bus")
	for _, s := range []string{"pci", "virtio"} {
		if err := os.MkdirAll(filepath.Join(bus, s), 0o755); err != nil {
			t.Fatal(err)
		}
	}
	for name, p := range ports { // p: pci, mac, "virtio" or ""
		dev := filepath.Join(root, "sys/devices/pci0000:00", p[0])
		must(t, os.MkdirAll(dev, 0o755))
		must(t, os.Symlink(filepath.Join(bus, "pci"), filepath.Join(dev, "subsystem")))
		if p[2] == "virtio" {
			dev = filepath.Join(dev, "virtio0")
			must(t, os.MkdirAll(dev, 0o755))
			must(t, os.Symlink(filepath.Join(bus, "virtio"), filepath.Join(dev, "subsystem")))
		}
		n := filepath.Join(root, "sys/class/net", name)
		must(t, os.MkdirAll(n, 0o755))
		must(t, os.Symlink(dev, filepath.Join(n, "device")))
		must(t, os.WriteFile(filepath.Join(n, "type"), []byte("1\n"), 0o644))
		must(t, os.WriteFile(filepath.Join(n, "address"), []byte(p[1]+"\n"), 0o644))
	}
	// lo: no device.
	must(t, os.MkdirAll(filepath.Join(root, "sys/class/net/lo"), 0o755))
	must(t, os.WriteFile(filepath.Join(root, "sys/class/net/lo/type"), []byte("772\n"), 0o644))
	return root
}

func must(t *testing.T, err error) {
	t.Helper()
	if err != nil {
		t.Fatal(err)
	}
}

func dmi(t *testing.T, root string, kv map[string]string) {
	d := filepath.Join(root, "sys/class/dmi/id")
	must(t, os.MkdirAll(d, 0o755))
	for k, v := range kv {
		must(t, os.WriteFile(filepath.Join(d, k), []byte(v+"\n"), 0o644))
	}
}

func TestDetect(t *testing.T) {
	for _, c := range []struct {
		kv   map[string]string
		want Kind
	}{
		{map[string]string{"sys_vendor": "Amazon EC2"}, AWS},
		{map[string]string{"sys_vendor": "Xen", "product_uuid": "EC2E1916-9099-7CAF-FD21-012345ABCDEF"}, AWS},
		{map[string]string{"sys_vendor": "Google", "product_name": "Google Compute Engine"}, GCP},
		{map[string]string{"sys_vendor": "Microsoft Corporation", "chassis_asset_tag": azureAssetTag}, Azure},
		{map[string]string{"sys_vendor": "VMware, Inc.", "product_uuid": "4231a1b2-0000"}, None},
	} {
		root := t.TempDir()
		dmi(t, root, c.kv)
		if got := Detect(root); got != c.want {
			t.Errorf("%v: %q, want %q", c.kv, got, c.want)
		}
	}
	if Detect(t.TempDir()) != None {
		t.Error("no DMI: not None")
	}
}

func TestParseUserData(t *testing.T) {
	got, err := ParseUserData([]byte("# comment\nADMIN_PASSWORD='a pass $word;'\nIPS_MODE=ips\r\nHOSTNAME_FW=\"fw-\\\"1\"\n\n"))
	if err != nil {
		t.Fatal(err)
	}
	if got["ADMIN_PASSWORD"] != "a pass $word;" || got["IPS_MODE"] != "ips" || got["HOSTNAME_FW"] != `fw-"1` {
		t.Fatalf("%q", got)
	}
	var z bytes.Buffer
	zw := gzip.NewWriter(&z)
	_, _ = zw.Write([]byte("IPS_MODE=off\n"))
	_ = zw.Close()
	if got, err := ParseUserData(z.Bytes()); err != nil || got["IPS_MODE"] != "off" {
		t.Fatalf("gzip: %q %v", got, err)
	}
	for _, bad := range []string{
		"#cloud-config\nusers: []\n",
		"#!/bin/sh\nrm -rf /\n",
		"Content-Type: multipart/mixed\n",
		"lower=1\n",
		"KEY=$(reboot)\n",
		"KEY=a b\n",
		"KEY='open\n",
		"KEY='x' trailing\n",
		strings.Repeat("A=1\n", MaxUserData/4+1),
	} {
		if _, err := ParseUserData([]byte(bad)); err == nil {
			t.Errorf("accepted %.30q", bad)
		}
	}
}

// imds is a fake EC2 instance metadata service (IMDSv2 only).
func imds(t *testing.T, userData string, nics map[string][4]string, up *time.Time) *httptest.Server {
	const token = "tok-123"
	return httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if up != nil && time.Now().Before(*up) {
			http.Error(w, "starting", http.StatusServiceUnavailable)
			return
		}
		if r.URL.Path == "/latest/api/token" {
			if r.Method != http.MethodPut || r.Header.Get("X-aws-ec2-metadata-token-ttl-seconds") == "" {
				http.Error(w, "bad token request", http.StatusBadRequest)
				return
			}
			_, _ = w.Write([]byte(token))
			return
		}
		if r.Header.Get("X-aws-ec2-metadata-token") != token {
			http.Error(w, "IMDSv1 refused", http.StatusUnauthorized)
			return
		}
		p := strings.TrimPrefix(r.URL.Path, "/latest/")
		switch {
		case p == "meta-data/instance-id":
			_, _ = w.Write([]byte("i-0123456789abcdef0"))
		case p == "meta-data/local-hostname":
			_, _ = w.Write([]byte("ip-10-0-1-10.eu-west-1.compute.internal"))
		case p == "user-data":
			if userData == "" {
				http.NotFound(w, r)
				return
			}
			_, _ = w.Write([]byte(userData))
		case p == "meta-data/network/interfaces/macs/":
			for mac := range nics {
				_, _ = w.Write([]byte(mac + "/\n"))
			}
		case strings.HasPrefix(p, "meta-data/network/interfaces/macs/"):
			mac, item, _ := strings.Cut(strings.TrimPrefix(p, "meta-data/network/interfaces/macs/"), "/")
			n, ok := nics[mac] // device-number, local-ipv4s, subnet-ipv4-cidr-block
			if !ok {
				http.NotFound(w, r)
				return
			}
			switch item {
			case "device-number":
				_, _ = w.Write([]byte(n[0]))
			case "local-ipv4s":
				_, _ = w.Write([]byte(n[1]))
			case "subnet-ipv4-cidr-block":
				_, _ = w.Write([]byte(n[2]))
			default:
				http.NotFound(w, r)
			}
		default:
			http.NotFound(w, r)
		}
	}))
}

func ports4() []Port {
	return []Port{
		{PCI: "0000:00:05.0", MAC: "0a:00:00:00:00:00"},
		{PCI: "0000:00:06.0", MAC: "0a:00:00:00:00:02"}, // the LAN by MAC, not by PCI order
		{PCI: "0000:00:07.0", MAC: "0a:00:00:00:00:01"},
	}
}

func TestAWS(t *testing.T) {
	up := time.Now().Add(1500 * time.Millisecond) // the service answers after the lease
	srv := imds(t, "IPS_MODE=ips\n", map[string][4]string{
		"0a:00:00:00:00:00": {"0", "10.0.0.10", "10.0.0.0/24"},
		"0a:00:00:00:00:01": {"1", "10.0.1.10\n10.0.1.11", "10.0.1.0/24"},
		"0a:00:00:00:00:02": {"2", "10.0.2.10", "10.0.2.0/24"},
	}, &up)
	defer srv.Close()
	c := &Client{Base: srv.URL, Wait: 10 * time.Second}
	m, err := c.AWS(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	a, err := Answers(m, ports4())
	if err != nil {
		t.Fatal(err)
	}
	want := map[string]string{
		"MGMT_PCI": "0000:00:05.0", "MGMT_ADDRESS": "dhcp",
		"WAN_PCI": "0000:00:07.0", "WAN_ADDRESS": "10.0.1.10/24", "WAN_GATEWAY": "10.0.1.1",
		"LAN_PCI": "0000:00:06.0", "LAN_ADDRESS": "10.0.2.10/24",
		"HOSTNAME_FW": "ip-10-0-1-10", "NTP_SERVERS": "169.254.169.123",
		"ADMIN_PASSWORD": "i-0123456789abcdef0", "IPS_MODE": "ips",
	}
	if len(a) != len(want) {
		t.Errorf("answers %q", a)
	}
	for k, v := range want {
		if a[k] != v {
			t.Errorf("%s = %q, want %q", k, a[k], v)
		}
	}

	// Two NICs: refused with the reason. A MAC that is not a port here: refused.
	two := imds(t, "", map[string][4]string{
		"0a:00:00:00:00:00": {"0", "10.0.0.10", "10.0.0.0/24"},
		"0a:00:00:00:00:01": {"1", "10.0.1.10", "10.0.1.0/24"},
	}, nil)
	defer two.Close()
	m, err = (&Client{Base: two.URL}).AWS(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	if _, err := Answers(m, ports4()); err == nil || !strings.Contains(err.Error(), "3 are needed") {
		t.Errorf("two NICs: %v", err)
	}
	m.NICs = append(m.NICs, NIC{Index: 2, MAC: "0a:ff:00:00:00:09"})
	if _, err := Answers(m, ports4()); err == nil || !strings.Contains(err.Error(), "not an Ethernet port on PCI") {
		t.Errorf("unknown MAC: %v", err)
	}

	// No service: the retries end after Wait.
	dead := httptest.NewServer(http.NotFoundHandler())
	dead.Close()
	start := time.Now()
	if _, err := (&Client{Base: dead.URL, Wait: 2 * time.Second}).AWS(context.Background()); err == nil {
		t.Error("no service: no error")
	}
	if d := time.Since(start); d < 2*time.Second || d > 6*time.Second {
		t.Errorf("gave up after %v", d)
	}
}

func TestGCP(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("Metadata-Flavor") != "Google" {
			http.Error(w, "no flavor", http.StatusForbidden)
			return
		}
		w.Header().Set("Metadata-Flavor", "Google")
		switch r.URL.Path {
		case "/computeMetadata/v1/instance/id":
			_, _ = w.Write([]byte("4512334209876543210"))
		case "/computeMetadata/v1/instance/hostname":
			_, _ = w.Write([]byte("FW_East.c.project.internal"))
		case "/computeMetadata/v1/instance/attributes/user-data":
			_, _ = w.Write([]byte("ADMIN_PASSWORD='given password 1'\n"))
		case "/computeMetadata/v1/instance/network-interfaces/":
			_, _ = w.Write([]byte(`[
 {"mac":"42:01:0a:00:00:02","ip":"10.0.0.2","subnetmask":"255.255.255.0","gateway":"10.0.0.1"},
 {"mac":"42:01:0a:01:00:02","ip":"10.1.0.2","subnetmask":"255.255.240.0","gateway":"10.1.0.1"},
 {"mac":"42:01:0a:02:00:02","ip":"10.2.0.2","subnetmask":"255.255.255.0","gateway":"10.2.0.1"},
 {"mac":"42:01:0a:03:00:02","ip":"10.3.0.2","subnetmask":"255.255.255.128","gateway":"10.3.0.1"}]`))
		default:
			http.NotFound(w, r)
		}
	}))
	defer srv.Close()
	m, err := (&Client{Base: srv.URL}).GCP(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	ports := []Port{
		{PCI: "0000:00:04.0", MAC: "42:01:0a:00:00:02"}, {PCI: "0000:00:05.0", MAC: "42:01:0a:01:00:02"},
		{PCI: "0000:00:06.0", MAC: "42:01:0a:02:00:02"}, {PCI: "0000:00:07.0", MAC: "42:01:0A:03:00:02"},
	}
	a, err := Answers(m, ports)
	if err != nil {
		t.Fatal(err)
	}
	for k, v := range map[string]string{
		"WAN_ADDRESS": "10.1.0.2/20", "WAN_GATEWAY": "10.1.0.1", "LAN_ADDRESS": "10.2.0.2/24",
		"DMZ_PCI": "0000:00:07.0", "DMZ_ADDRESS": "10.3.0.2/25", "HOSTNAME_FW": "fw-east",
		"ADMIN_PASSWORD": "given password 1", "NTP_SERVERS": "metadata.google.internal",
	} {
		if a[k] != v {
			t.Errorf("%s = %q, want %q", k, a[k], v)
		}
	}
}

func TestSeedAndWrite(t *testing.T) {
	dir := t.TempDir()
	must(t, os.WriteFile(filepath.Join(dir, "meta-data"), []byte("instance-id: iid-gencore-lab-01\nlocal-hostname: lab-fw\n"), 0o644))
	must(t, os.WriteFile(filepath.Join(dir, "user-data"), []byte("LAN_ADDRESS=10.50.0.1/24\nCLICKHOUSE=none\nTIMEZONE='Europe/London'\nNOTE=\"it's\"\n"), 0o644))
	m, err := Seed(dir)
	if err != nil {
		t.Fatal(err)
	}
	if m.InstanceID != "iid-gencore-lab-01" || m.Hostname != "lab-fw" {
		t.Fatalf("%+v", m)
	}
	root := fakeSysfs(t, map[string][3]string{
		"enp0s3": {"0000:00:03.0", "52:54:00:00:00:01", "virtio"},
		"enp0s4": {"0000:00:04.0", "52:54:00:00:00:02", "virtio"},
		"ens5":   {"0000:00:05.0", "52:54:00:00:00:03", ""},
	})
	ports, err := Ports(root)
	if err != nil || len(ports) != 3 || ports[0].PCI != "0000:00:03.0" || ports[2].MAC != "52:54:00:00:00:03" {
		t.Fatalf("ports %+v %v", ports, err)
	}
	a, err := Answers(m, ports)
	if err != nil {
		t.Fatal(err)
	}
	if a["LAN_ADDRESS"] != "10.50.0.1/24" || a["WAN_ADDRESS"] != "dhcp" || a["ADMIN_PASSWORD"] != "iid-gencore-lab-01" || a["HOSTNAME_FW"] != "lab-fw" {
		t.Fatalf("%q", a)
	}

	// The written file sources in the shell to the same values, quotes and all.
	a["ADMIN_PASSWORD"] = `p'a$s"w\o` + "`rd`"
	var buf bytes.Buffer
	must(t, Write(&buf, NoCloud, a))
	f := filepath.Join(t.TempDir(), "install.conf")
	must(t, os.WriteFile(f, buf.Bytes(), 0o600))
	out, err := exec.Command("bash", "-c", `. "$1"; printf '%s\n' "$ADMIN_PASSWORD" "$NOTE" "$TIMEZONE"`, "-", f).Output()
	if err != nil {
		t.Fatal(err)
	}
	if got := string(out); got != a["ADMIN_PASSWORD"]+"\nit's\nEurope/London\n" {
		t.Errorf("sourced %q", got)
	}

	// A short instance ID needs a password in the user data.
	m.InstanceID = "iid-local"
	if _, err := Answers(m, ports); err == nil {
		t.Error("short instance ID accepted as the password")
	}
}

func TestHostname(t *testing.T) {
	for in, want := range map[string]string{
		"ip-10-0-1-10.ec2.internal": "ip-10-0-1-10", "FW_East": "fw-east", "-x-": "x",
		strings.Repeat("a", 70): strings.Repeat("a", 63), "...": "", "": "",
	} {
		if got := hostname(in); got != want {
			t.Errorf("%q: %q, want %q", in, got, want)
		}
	}
}
