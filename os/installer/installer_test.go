package main

import (
	"bufio"
	"bytes"
	"compress/gzip"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
)

func fixture(t *testing.T) string {
	t.Helper()
	root := t.TempDir()
	mk := func(p, v string) {
		p = filepath.Join(root, p)
		if err := os.MkdirAll(filepath.Dir(p), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(p, []byte(v+"\n"), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	mk("sys/block/sda/size", "62914560") // 32 GB
	mk("sys/block/sda/device/vendor", "ATA")
	mk("sys/block/sda/device/model", "Samsung SSD")
	mk("sys/block/sda/removable", "0")
	mk("sys/block/sda/sda1/partition", "1")
	mk("sys/block/nvme0n1/size", "1953525168") // 1 TB
	mk("sys/block/nvme0n1/nvme0n1p1/partition", "1")
	mk("sys/block/sdb/size", "15000000") // 7.7 GB stick
	mk("sys/block/sdb/removable", "1")
	mk("sys/block/sr0/size", "2000000")
	mk("sys/block/loop0/size", "100")
	for _, d := range []struct{ pci, class, vendor string }{
		{"0000:03:00.1", "0x020000", "0x8086"}, {"0000:03:00.0", "0x020000", "0x8086"},
		{"0000:00:1f.2", "0x010601", "0x8086"}, {"0000:05:00.0", "0x020000", "0x15b3"},
	} {
		mk("sys/bus/pci/devices/"+d.pci+"/class", d.class)
		mk("sys/bus/pci/devices/"+d.pci+"/vendor", d.vendor)
		mk("sys/bus/pci/devices/"+d.pci+"/device", "0x1592")
		mk("sys/bus/pci/devices/"+d.pci+"/numa_node", "-1")
	}
	return root
}

func TestHardware(t *testing.T) {
	root := fixture(t)
	ds, err := Disks(root, "sdb")
	if err != nil {
		t.Fatal(err)
	}
	if len(ds) != 2 || ds[0].Name != "nvme0n1" || ds[1].Model != "ATA Samsung SSD" {
		t.Fatalf("disks %+v", ds)
	}
	if all, _ := Disks(root, ""); len(LargeEnough(all)) != 2 || len(all) != 3 {
		t.Fatalf("size filter: %+v", all)
	}
	if p, err := PartitionPath(root, ds[0], 1); err != nil || p != "/dev/nvme0n1p1" {
		t.Fatalf("nvme partition: %s %v", p, err)
	}
	ps, err := Ports(root)
	if err != nil {
		t.Fatal(err)
	}
	if len(ps) != 3 || ps[0].PCI != "0000:03:00.0" || ps[2].VendorName() != "Mellanox/NVIDIA" || ps[0].NUMA != 0 {
		t.Fatalf("ports %+v", ps)
	}
}

func TestAnswersAutoConfAndInstallConf(t *testing.T) {
	root := fixture(t)
	ds, _ := Disks(root, "")
	ds = LargeEnough(ds)
	ps, _ := Ports(root)
	conf := `# unattended
INSTALL_DISK=/dev/sda
INSTALL_DONE=poweroff
HOSTNAME_FW=fw1   # comment
MGMT_ADDRESS=10.0.2.15/24
MGMT_GATEWAY="10.0.2.2"
ADMIN_PASSWORD='p@ss "w0rd" $HOME!'
CLICKHOUSE=local
TIMEZONE=Europe/Berlin
`
	// Concatenated quotes are refused rather than half-read.
	if _, err := Conf(strings.NewReader("A='it''s'\n")); err == nil {
		t.Fatal("concatenated quotes accepted")
	}
	if _, err := Conf(strings.NewReader("A='x' y\n")); err == nil {
		t.Fatal("text after a quoted value accepted")
	}
	if _, err := Conf(strings.NewReader("A=\"$HOME\"\n")); err == nil {
		t.Fatal("expansion in double quotes accepted")
	}
	c, err := Conf(strings.NewReader(conf))
	if err != nil {
		t.Fatal(err)
	}
	a := &Answers{}
	a.FromConf(c)
	a.Defaults(ps)
	if err := a.Validate(ds, ps); err != nil {
		t.Fatal(err)
	}
	if a.MgmtPCI != "0000:03:00.0" || a.WANPCI != "0000:03:00.1" || a.LANPCI != "0000:05:00.0" || a.Done != "poweroff" || a.WANAddress != "dhcp" {
		t.Fatalf("defaults %+v", a)
	}
	// First boot sources the file with bash: every value must come back exactly.
	f := filepath.Join(t.TempDir(), "install.conf")
	if err := os.WriteFile(f, []byte(a.InstallConf("1.0")), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := exec.LookPath("bash"); err == nil {
		out, err := exec.Command("bash", "-c", `. "$1"; printf '%s|%s|%s|%s|%s|%s' "$ADMIN_PASSWORD" "$MGMT_ADDRESS" "$LAN_PCI" "$DNS_SERVERS" "$CLICKHOUSE" "$TIMEZONE"`, "x", f).Output()
		if err != nil || string(out) != `p@ss "w0rd" $HOME!|10.0.2.15/24|0000:05:00.0|1.1.1.1 9.9.9.9|local|Europe/Berlin` {
			t.Fatalf("sourced: %q %v", out, err)
		}
	}

	for _, bad := range []func(*Answers){
		func(a *Answers) { a.WANPCI = a.LANPCI },
		func(a *Answers) { a.LANAddress = "dhcp" },
		func(a *Answers) { a.LANAddress = "192.168.1.0/24" },
		func(a *Answers) { a.MgmtGateway = "10.9.9.9" },
		func(a *Answers) { a.Password = "short" },
		func(a *Answers) { a.Disk = "/dev/sdb" },
		func(a *Answers) { a.MgmtPCI = "0000:00:1f.2" },
		func(a *Answers) { a.Hostname = "bad_name" },
	} {
		b := *a
		bad(&b)
		if err := b.Validate(ds, ps); err == nil {
			t.Fatalf("accepted %+v", b)
		}
	}
}

type fileTarget struct{ *os.File }

func image(t *testing.T, data []byte) ([]byte, string) {
	t.Helper()
	var gz bytes.Buffer
	w := gzip.NewWriter(&gz)
	_, _ = w.Write(data)
	_ = w.Close()
	sum := sha256.Sum256(gz.Bytes())
	return gz.Bytes(), hex.EncodeToString(sum[:])
}

func TestWriteImage(t *testing.T) {
	data := make([]byte, 5*block+123)
	copy(data, "GPT header")
	copy(data[3*block:], "slot A root")
	copy(data[len(data)-10:], "backup gpt")
	gz, sum := image(t, data)

	p := filepath.Join(t.TempDir(), "disk")
	old := bytes.Repeat([]byte{0xAA}, 8*block)
	if err := os.WriteFile(p, old, 0o600); err != nil {
		t.Fatal(err)
	}
	f, _ := os.OpenFile(p, os.O_RDWR, 0)
	defer f.Close()
	if err := Clear(fileTarget{f}, int64(len(old))); err != nil {
		t.Fatal(err)
	}
	var seen int64
	n, err := WriteImage(fileTarget{f}, bytes.NewReader(gz), sum, func(d int64) { seen = d })
	if err != nil || n != int64(len(data)) || seen != n {
		t.Fatalf("write: %d %d %v", n, seen, err)
	}
	got, _ := os.ReadFile(p)
	if !bytes.Equal(got[:block], data[:block]) || !bytes.Equal(got[3*block:3*block+11], []byte("slot A root")) ||
		!bytes.Equal(got[len(data)-10:len(data)], []byte("backup gpt")) {
		t.Fatal("image content not written")
	}
	// Zero blocks were skipped (the old content stays), the old backup header at the end is gone.
	if got[block+5] != 0xAA || !bytes.Equal(got[len(got)-block:], make([]byte, block)) {
		t.Fatal("zero runs written or the disk's end not cleared")
	}

	// A damaged image: an error, and the start of the disk is cleared again.
	bad := append([]byte{}, gz...)
	_, wrong := image(t, []byte("other"))
	if _, err := WriteImage(fileTarget{f}, bytes.NewReader(bad), wrong, nil); !errors.Is(err, ErrDamaged) {
		t.Fatalf("checksum mismatch: %v", err)
	}
	got, _ = os.ReadFile(p)
	if !bytes.Equal(got[:block], make([]byte, block)) {
		t.Fatal("a damaged image left a bootable start")
	}
	if s, err := SumFor([]byte(sum+"  "+imageName+"\nffff  other\n"), imageName); err != nil || s != sum {
		t.Fatalf("SumFor: %s %v", s, err)
	}
}

func TestDialogue(t *testing.T) {
	root := fixture(t)
	ds, _ := Disks(root, "")
	ds = LargeEnough(ds)
	ps, _ := Ports(root)
	a := &Answers{}
	a.Defaults(ps)
	// Disk 2 (sda); host name; management port default, a bad then a static address and its
	// gateway; WAN: the management port first (refused), then port 2, dhcp; LAN default with a
	// network address (refused) then a host address; DNS default; password too short, then twice.
	in := strings.Join([]string{
		"2", "fw-hq",
		"", "10.0.0.5", "10.0.0.5/24", "10.0.0.1",
		"1", "2", "",
		"", "192.168.10.0/24", "192.168.10.1/24",
		"",
		"short", "correct horse battery", "correct horse battery",
		"erase",
	}, "\n") + "\n"
	var out bytes.Buffer
	u := &UI{In: bufio.NewReader(strings.NewReader(in)), Out: &out}
	if err := u.Dialogue(a, ds, ps); err != nil {
		t.Fatal(err, out.String())
	}
	if err := a.Validate(ds, ps); err != nil {
		t.Fatal(err)
	}
	ok, err := u.Confirm(a)
	if err != nil || !ok {
		t.Fatalf("confirm %v %v", ok, err)
	}
	if a.Disk != "/dev/sda" || a.Hostname != "fw-hq" || a.MgmtAddress != "10.0.0.5/24" || a.MgmtGateway != "10.0.0.1" ||
		a.WANPCI != "0000:03:00.1" || a.WANAddress != "dhcp" || a.LANAddress != "192.168.10.1/24" || a.Password != "correct horse battery" {
		t.Fatalf("answers %+v\n%s", a, out.String())
	}
	for _, want := range []string{"already has a role", "network or broadcast", "characters or more", "Everything on /dev/sda is erased"} {
		if !strings.Contains(out.String(), want) {
			t.Fatalf("output lacks %q:\n%s", want, out.String())
		}
	}
	// End of input cancels.
	u = &UI{In: bufio.NewReader(strings.NewReader("")), Out: &out}
	if err := u.Dialogue(&Answers{}, ds, ps); !errors.Is(err, ErrAborted) {
		t.Fatalf("eof: %v", err)
	}
}

func TestSecureBootState(t *testing.T) {
	root := t.TempDir()
	if got := SecureBootState(root); got != "not UEFI" {
		t.Fatalf("no efi: %q", got)
	}
	vars := filepath.Join(root, "sys/firmware/efi/efivars")
	if err := os.MkdirAll(vars, 0o755); err != nil {
		t.Fatal(err)
	}
	if got := SecureBootState(root); got != "off" {
		t.Fatalf("no variable: %q", got)
	}
	f := filepath.Join(vars, "SecureBoot-8be4df61-93ca-11d2-aa0d-00e098032b8c")
	for _, c := range []struct {
		b    []byte
		want string
	}{{[]byte{6, 0, 0, 0, 1}, "on"}, {[]byte{6, 0, 0, 0, 0}, "off"}} {
		if err := os.WriteFile(f, c.b, 0o644); err != nil {
			t.Fatal(err)
		}
		if got := SecureBootState(root); got != c.want {
			t.Fatalf("%v: %q, want %q", c.b, got, c.want)
		}
	}
}
