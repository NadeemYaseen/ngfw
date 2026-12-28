package main

import (
	"context"
	"flag"
	"fmt"
	"os"
	"path/filepath"
	"syscall"
	"time"

	"github.com/gencore/ngfw/agent/internal/cloudboot"
)

// exitNoCloud: no NoCloud seed and no known cloud: first boot takes its default roles.
const exitNoCloud = 3

// runCloudAnswers writes first boot's answers from a NoCloud seed or a cloud's metadata
// (OS-09, ADR-0172). gencore-firstboot runs it when the boot partition has no answers.
func runCloudAnswers(args []string, stdout, stderr *os.File) int {
	fs := flag.NewFlagSet("cloud-answers", flag.ContinueOnError)
	fs.SetOutput(stderr)
	out := fs.String("out", "", "file to write the answers to (install.conf lines)")
	root := fs.String("root", "/", "sysfs root (tests)")
	seed := fs.String("seed", "", "a mounted NoCloud seed directory (default: the filesystem labelled cidata, mounted read-only)")
	base := fs.String("metadata", cloudboot.MetadataURL, "metadata service URL (tests)")
	wait := fs.Duration("wait", 60*time.Second, "how long to retry the metadata service's first answer")
	if err := fs.Parse(args); err != nil || *out == "" {
		if *out == "" {
			fmt.Fprintln(stderr, "cloud-answers: -out is required")
		}
		return exitConfig
	}
	ctx, cancel := context.WithTimeout(context.Background(), *wait+2*time.Minute)
	defer cancel()

	var (
		meta cloudboot.Meta
		err  error
	)
	dir := *seed
	if dir == "" {
		var unmount func()
		if dir, unmount, err = mountSeed(); err != nil {
			fmt.Fprintln(stderr, "cloud-answers:", err)
			return 1
		}
		defer unmount()
	}
	c := &cloudboot.Client{Base: *base, Wait: *wait}
	switch kind := cloudboot.Detect(*root); {
	case dir != "":
		meta, err = cloudboot.Seed(dir)
	case kind == cloudboot.AWS:
		meta, err = c.AWS(ctx)
	case kind == cloudboot.GCP:
		meta, err = c.GCP(ctx)
	case kind == cloudboot.Azure:
		err = fmt.Errorf("this is an Azure VM: Azure is not supported yet (its NICs are not on PCI; ADR-0172)")
	default:
		fmt.Fprintln(stdout, "cloud-answers: no NoCloud seed and no known cloud")
		return exitNoCloud
	}
	if err != nil {
		fmt.Fprintln(stderr, "cloud-answers:", err)
		return 1
	}
	ports, err := cloudboot.Ports(*root)
	if err != nil {
		fmt.Fprintln(stderr, "cloud-answers: ports:", err)
		return 1
	}
	answers, err := cloudboot.Answers(meta, ports)
	if err != nil {
		fmt.Fprintf(stderr, "cloud-answers: %s: %v\n", meta.Kind, err)
		return 1
	}
	tmp := *out + ".tmp"
	f, err := os.OpenFile(tmp, os.O_WRONLY|os.O_CREATE|os.O_TRUNC, 0o600)
	if err == nil {
		err = cloudboot.Write(f, meta.Kind, answers)
		if cerr := f.Close(); err == nil {
			err = cerr
		}
	}
	if err == nil {
		err = os.Rename(tmp, *out)
	}
	if err != nil {
		_ = os.Remove(tmp)
		fmt.Fprintln(stderr, "cloud-answers:", err)
		return 1
	}
	fmt.Fprintf(stdout, "cloud-answers: %s instance %s: answers in %s\n", meta.Kind, meta.InstanceID, *out)
	return exitOK
}

// mountSeed mounts the NoCloud seed (label cidata or CIDATA, ISO 9660 or vfat) read-only; dir
// is "" without one.
func mountSeed() (dir string, unmount func(), err error) {
	unmount = func() {}
	var dev string
	for _, l := range []string{"cidata", "CIDATA"} {
		if p, err := filepath.EvalSymlinks("/dev/disk/by-label/" + l); err == nil {
			dev = p
			break
		}
	}
	if dev == "" {
		return "", unmount, nil
	}
	dir, err = os.MkdirTemp("/run", "gencore-seed-")
	if err != nil {
		return "", unmount, err
	}
	for _, fstype := range []string{"iso9660", "vfat"} {
		if err = syscall.Mount(dev, dir, fstype, syscall.MS_RDONLY|syscall.MS_NOSUID|syscall.MS_NODEV|syscall.MS_NOEXEC, ""); err == nil {
			return dir, func() { _ = syscall.Unmount(dir, 0); _ = os.Remove(dir) }, nil
		}
	}
	_ = os.Remove(dir)
	return "", unmount, fmt.Errorf("NoCloud seed %s: cannot mount it (ISO 9660 or vfat): %v", dev, err)
}
