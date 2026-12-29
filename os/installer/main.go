// Command gencore-installer installs GencoreOS from the ISO/USB media (OS-04, ADR-0086). It runs
// in the image's own initrd (gencore-installer.target): it finds the media, asks for the disk,
// ports, addresses and admin password (or reads gencore/auto.conf), writes the disk image,
// leaves the answers on the new ESP for first boot (ADR-0063), and restarts.
package main

import (
	"bufio"
	"errors"
	"flag"
	"fmt"
	"net/netip"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"time"

	"golang.org/x/term"
)

// The media (os/make-iso.sh).
const (
	mediaLabel = "GENCOREOS"
	imageName  = "gencoreos-ab.raw.gz"
)

func main() {
	root := flag.String("root", "/", "sysfs root (tests)")
	media := flag.String("media", "", "mounted media directory (default: find and mount the media labelled "+mediaLabel+")")
	flag.Parse()
	if err := run(*root, *media); err != nil {
		fmt.Fprintf(os.Stderr, "\nINSTALLER failed: %v\n", err)
		fmt.Fprintln(os.Stderr, "Nothing is left half-installed that could boot. Press Enter to restart, or power off.")
		_, _ = bufio.NewReader(os.Stdin).ReadString('\n')
		_ = exec.Command("systemctl", "reboot").Run()
		os.Exit(1)
	}
}

func run(root, media string) error {
	out := os.Stdout
	mediaDisk := ""
	if media == "" {
		dev, err := waitLabel(mediaLabel, 60*time.Second)
		if err != nil {
			return err
		}
		media = "/run/gencore-media"
		if err := mount(dev, media, "iso9660", "ro"); err != nil {
			return fmt.Errorf("mounting the installation media %s: %w", dev, err)
		}
		mediaDisk = DiskOf(root, dev)
	}
	version := strings.TrimSpace(readTrim(filepath.Join(media, "gencore/version")))
	fmt.Fprintf(out, "\nGencoreOS %s installer (Secure Boot %s)\n\n", version, SecureBootState(root))

	all, err := Disks(root, mediaDisk)
	if err != nil {
		return err
	}
	disks := LargeEnough(all)
	if len(disks) == 0 {
		return fmt.Errorf("no disk of %s or more found (found: %s)", HumanBytes(MinDiskBytes), diskNames(all))
	}
	ports, err := Ports(root)
	if err != nil {
		return err
	}
	if len(ports) < 3 {
		return fmt.Errorf("found %d Ethernet port(s); GencoreOS needs 3 (management, WAN, LAN)", len(ports))
	}

	a := &Answers{}
	auto := false
	if f, err := os.Open(filepath.Join(media, "gencore/auto.conf")); err == nil {
		c, err := Conf(f)
		f.Close()
		if err != nil {
			return fmt.Errorf("gencore/auto.conf: %w", err)
		}
		a.FromConf(c)
		auto = true
		if a.Disk == "first" || a.Disk == "" {
			a.Disk = disks[0].Path
		}
	}
	a.Defaults(ports)
	if !auto {
		ui := &UI{In: bufio.NewReader(os.Stdin), Out: out}
		if term.IsTerminal(int(os.Stdin.Fd())) {
			ui.Secret = func() (string, error) {
				b, err := term.ReadPassword(int(os.Stdin.Fd()))
				return string(b), err
			}
		}
		for {
			if err := ui.Dialogue(a, disks, ports); err != nil {
				return err
			}
			if err := a.Validate(disks, ports); err != nil {
				fmt.Fprintf(out, "\n%v\n\n", err)
				continue
			}
			ok, err := ui.Confirm(a)
			if err != nil {
				return err
			}
			if ok {
				break
			}
			fmt.Fprintln(out, "\nNot erased. Answer again (Enter keeps each value).")
		}
	} else if err := a.Validate(disks, ports); err != nil {
		return fmt.Errorf("gencore/auto.conf: %w", err)
	} else {
		fmt.Fprintf(out, "Unattended installation (gencore/auto.conf):\n%s\n", a.Summary())
	}

	if err := install(root, media, version, a, disks); err != nil {
		return err
	}
	fmt.Fprintf(out, "\nINSTALLER done: GencoreOS %s is on %s.\n", version, a.Disk)
	if a.Done == "poweroff" {
		fmt.Fprintln(out, "Powering off.")
		return exec.Command("systemctl", "poweroff").Run()
	}
	if !auto {
		fmt.Fprintln(out, "Remove the installation media, then press Enter to restart.")
		_, _ = bufio.NewReader(os.Stdin).ReadString('\n')
	} else {
		fmt.Fprintln(out, "Restarting in 10 seconds.")
		time.Sleep(10 * time.Second)
	}
	return exec.Command("systemctl", "reboot").Run()
}

func install(root, media, version string, a *Answers, disks []Disk) error {
	d := disks[slicesIndex(disks, a.Disk)]
	sums, err := os.ReadFile(filepath.Join(media, "gencore/SHA256SUMS"))
	if err != nil {
		return err
	}
	want, err := SumFor(sums, imageName)
	if err != nil {
		return err
	}
	src, err := os.Open(filepath.Join(media, "gencore", imageName))
	if err != nil {
		return err
	}
	defer src.Close()
	t, err := openTarget(d.Path)
	if err != nil {
		return fmt.Errorf("%s is in use (mounted?): %w", d.Path, err)
	}
	defer t.Close()
	fmt.Printf("\nWriting GencoreOS to %s\n", d.Path)
	if err := Clear(t, d.Bytes); err != nil {
		return err
	}
	last := -1
	start := time.Now()
	n, err := WriteImage(t, src, want, func(done int64) {
		// The image is about 9.5 GB; report every 10% of the disk image written.
		if pct := int(done * 100 / 9_600_000_000); pct/10 != last/10 && pct <= 100 {
			last = pct
			fmt.Printf("  %3d%%\n", pct/10*10)
		}
	})
	if err != nil {
		return err
	}
	fmt.Printf("  %s written and verified in %s\n", HumanBytes(n), time.Since(start).Round(time.Second))
	if err := t.Close(); err != nil {
		return err
	}
	// The kernel reads the new partition table; udev makes the partitions' device nodes.
	_ = exec.Command("blockdev", "--rereadpt", d.Path).Run()
	_ = exec.Command("udevadm", "settle", "--timeout=30").Run()

	esp, err := PartitionPath(root, d, 1)
	if err != nil {
		return err
	}
	dir := "/run/gencore-esp"
	if err := mount(esp, dir, "vfat", "rw"); err != nil {
		return fmt.Errorf("mounting the new disk's ESP %s: %w", esp, err)
	}
	defer func() { _ = exec.Command("umount", dir).Run() }()
	if err := os.MkdirAll(filepath.Join(dir, "gencore"), 0o700); err != nil {
		return err
	}
	if err := os.WriteFile(filepath.Join(dir, "gencore/install.conf"), []byte(a.InstallConf(version)), 0o600); err != nil {
		return err
	}
	if err := exec.Command("umount", dir).Run(); err != nil {
		return fmt.Errorf("unmounting the ESP: %w", err)
	}
	_ = exec.Command("sync").Run()
	fmt.Println("  answers written for first boot")
	return nil
}

// waitLabel waits for udev's link to a file system label (USB media enumerate slowly).
func waitLabel(label string, timeout time.Duration) (string, error) {
	link := "/dev/disk/by-label/" + label
	deadline := time.Now().Add(timeout)
	for {
		if p, err := filepath.EvalSymlinks(link); err == nil {
			return p, nil
		}
		if time.Now().After(deadline) {
			return "", fmt.Errorf("the installation media (label %s) was not found", label)
		}
		_ = exec.Command("udevadm", "settle", "--timeout=5").Run()
		time.Sleep(time.Second)
	}
}

func mount(dev, dir, fstype, opts string) error {
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return err
	}
	out, err := exec.Command("mount", "-t", fstype, "-o", opts, dev, dir).CombinedOutput()
	if err != nil {
		return fmt.Errorf("%v: %s", err, strings.TrimSpace(string(out)))
	}
	return nil
}

func diskNames(ds []Disk) string {
	if len(ds) == 0 {
		return "none"
	}
	var s []string
	for _, d := range ds {
		s = append(s, d.Name+" "+HumanBytes(d.Bytes))
	}
	return strings.Join(s, ", ")
}

// dnsError checks a list of DNS server addresses.
func dnsError(s string) error {
	f := strings.Fields(s)
	if len(f) == 0 {
		return errors.New("at least one address")
	}
	for _, v := range f {
		if _, err := netip.ParseAddr(v); err != nil {
			return fmt.Errorf("%q is not an address", v)
		}
	}
	return nil
}

// SecureBootState is "on", "off" or "not UEFI": the firmware's SecureBoot variable (attributes,
// then one byte) under root's /sys. Support asks for it when media does not start (ADR-0174).
func SecureBootState(root string) string {
	if _, err := os.Stat(filepath.Join(root, "sys/firmware/efi")); err != nil {
		return "not UEFI"
	}
	b, err := os.ReadFile(filepath.Join(root, "sys/firmware/efi/efivars/SecureBoot-8be4df61-93ca-11d2-aa0d-00e098032b8c"))
	if err == nil && len(b) == 5 && b[4] == 1 {
		return "on"
	}
	return "off"
}
