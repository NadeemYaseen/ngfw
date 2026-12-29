package osslot

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

// statusJSON is `rauc status --detailed --output-format=json` of RAUC 1.13 on the A/B image,
// slot B holding an installed bundle (trimmed).
const statusJSON = `{"compatible":"gencore-ngfw-x86_64","variant":"","booted":"A","boot_primary":"rootfs.1",
"slots":[{"verity.0":{"class":"verity","device":"/dev/disk/by-partlabel/gc-verity-A","type":"raw","bootname":null,"state":"active","parent":"rootfs.0","mountpoint":null,"boot_status":null}},
{"rootfs.0":{"class":"rootfs","device":"/dev/disk/by-partlabel/gc-root-A","type":"raw","bootname":"A","state":"booted","parent":null,"mountpoint":null,"boot_status":"good"}},
{"rootfs.1":{"class":"rootfs","device":"/dev/disk/by-partlabel/gc-root-B","type":"raw","bootname":"B","state":"inactive","parent":null,"mountpoint":null,"boot_status":"good",
 "slot_status":{"bundle":{"compatible":"gencore-ngfw-x86_64","version":"0.1.0"},"installed":{"timestamp":"2026-12-23T10:00:00Z","count":1},"status":"ok"}}},
{"boot.1":{"class":"boot","device":"/dev/disk/by-partlabel/gc-boot-B","type":"raw","bootname":null,"state":"inactive","parent":"rootfs.1","mountpoint":null,"boot_status":null}}]}`

func TestParseRAUCStatus(t *testing.T) {
	var st Status
	if err := parseRAUCStatus([]byte(statusJSON), &st); err != nil {
		t.Fatal(err)
	}
	if st.Booted != "A" || st.Primary != "B" || st.Compatible != "gencore-ngfw-x86_64" || len(st.Slots) != 2 {
		t.Fatalf("%+v", st)
	}
	if b := st.Slots[1]; b.Bootname != "B" || b.Version != "0.1.0" || b.State != "inactive" || b.BootStatus != "good" {
		t.Fatalf("slot B %+v", b)
	}
	if err := parseRAUCStatus([]byte("not json"), &st); err == nil {
		t.Fatal("garbage accepted")
	}
}

// fakeRAUC writes a shell script standing in for rauc: info succeeds for bundles whose content
// starts with "good", install waits for the file "go" in its directory, then succeeds.
func fakeRAUC(t *testing.T, dir string) string {
	t.Helper()
	p := filepath.Join(dir, "rauc")
	script := `#!/bin/sh
case "$1" in
status) cat "` + dir + `/status.json" ;;
info) head -c 4 "$3" | grep -q good || { echo "rauc-Message: signature verification failed" >&2; exit 1; }
      echo "RAUC_MF_COMPATIBLE='gencore-ngfw-x86_64'"; echo "RAUC_MF_VERSION='0.1.0'"
      grep -q old "$3" || { echo "RAUC_META_GENCORE_BOOT='uki'"; echo "RAUC_META_GENCORE_DATA_ENCRYPTION='luks2-tpm2'"; } ;;
install) while [ ! -e "` + dir + `/go" ]; do sleep 0.01; done; [ -e "` + dir + `/fail" ] && { echo "Installing failed: no space" >&2; exit 1; }; exit 0 ;;
esac
`
	if err := os.WriteFile(p, []byte(script), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, "status.json"), []byte(statusJSON), 0o644); err != nil {
		t.Fatal(err)
	}
	return p
}

func TestManager(t *testing.T) {
	d := t.TempDir()
	rebooted := 0
	m := &Manager{
		Command: fakeRAUC(t, d), Spool: filepath.Join(d, "spool"), Pending: filepath.Join(d, "pending.json"),
		Cmdline: write(t, filepath.Join(d, "cmdline"), "rauc.slot=A"), BootID: write(t, filepath.Join(d, "boot"), "b1"),
		Reboot: func(context.Context) error { rebooted++; return nil },
	}
	ctx := context.Background()
	if st := m.Status(ctx); !st.Available || st.Booted != "A" || len(st.Slots) != 2 {
		t.Fatalf("status %+v", st)
	}
	if err := m.RebootNow(ctx); !errors.Is(err, ErrNoReboot) {
		t.Fatalf("reboot without an update: %v", err)
	}
	// Refused by RAUC's check: nothing installed, the error reported.
	if _, err := m.Install(ctx, strings.NewReader("evil bundle")); err == nil || !strings.Contains(err.Error(), "signature verification failed") {
		t.Fatalf("bad bundle: %v", err)
	}
	if st := m.Status(ctx); st.Installing || !strings.Contains(st.Error, "signature") {
		t.Fatalf("after a refused bundle %+v", st)
	}
	// ADR-0131 §7: on an encrypted appliance, a release without the meta is refused.
	encrypted := true
	m.Encrypted = func() bool { return encrypted }
	if _, err := m.Install(ctx, strings.NewReader("good old bundle")); !errors.Is(err, ErrCannotOpenData) {
		t.Fatalf("old release on an encrypted appliance: %v", err)
	}
	encrypted = false
	v, err := m.Install(ctx, strings.NewReader("good bundle"))
	if err != nil || v != "0.1.0" {
		t.Fatalf("install: %q %v", v, err)
	}
	if _, err := m.Install(ctx, strings.NewReader("good")); !errors.Is(err, ErrBusy) {
		t.Fatalf("second install while busy: %v", err)
	}
	if err := m.RebootNow(ctx); !errors.Is(err, ErrBusy) {
		t.Fatalf("reboot while installing: %v", err)
	}
	write(t, filepath.Join(d, "go"), "")
	waitFor(t, func() bool { return !m.Status(ctx).Installing })
	if st := m.Status(ctx); !st.RebootPending || st.Error != "" || st.Version != "0.1.0" {
		t.Fatalf("after the install %+v", st)
	}
	if _, err := os.Stat(m.Pending); err != nil {
		t.Fatalf("no record for the reboot: %v", err)
	}
	if err := m.RebootNow(ctx); err != nil || rebooted != 1 {
		t.Fatalf("reboot: %v (%d)", err, rebooted)
	}
	// A failing install reports RAUC's last line.
	write(t, filepath.Join(d, "fail"), "")
	if _, err := m.Install(ctx, strings.NewReader("good bundle")); err != nil {
		t.Fatal(err)
	}
	waitFor(t, func() bool { return !m.Status(ctx).Installing })
	if st := m.Status(ctx); st.Error != "rauc install: Installing failed: no space" {
		t.Fatalf("failed install %+v", st)
	}
	// The software edition.
	sw := &Manager{Command: m.Command, Cmdline: write(t, filepath.Join(d, "cmdline-sw"), "root=/dev/sda1")}
	if _, err := sw.Install(ctx, strings.NewReader("good")); !errors.Is(err, ErrUnavailable) {
		t.Fatalf("software edition: %v", err)
	}
	if st := sw.Status(ctx); st.Available {
		t.Fatal("software edition reported available")
	}
}

func waitFor(t *testing.T, ok func() bool) {
	t.Helper()
	for range 500 {
		if ok() {
			return
		}
		time.Sleep(10 * time.Millisecond)
	}
	t.Fatal("timed out")
}

func TestParseBundleInfo(t *testing.T) {
	info := ParseBundleInfo([]byte("RAUC_MF_COMPATIBLE='gencore-ngfw-x86_64'\nRAUC_MF_VERSION='1.0'\nRAUC_MF_DESCRIPTION='it'\\''s'\n" +
		"RAUC_META_GENCORE_DATA_ENCRYPTION='luks2-tpm2'\nRAUC_META_GENCORE_BOOT='uki'\nRAUC_IMAGE_NAME_1='root.img'\n"))
	if info.Compatible != "gencore-ngfw-x86_64" || info.Version != "1.0" || info.Meta["gencore.data_encryption"] != DataEncryption || info.Meta["gencore.boot"] != "uki" || len(info.Meta) != 2 {
		t.Fatalf("%+v", info)
	}
}
