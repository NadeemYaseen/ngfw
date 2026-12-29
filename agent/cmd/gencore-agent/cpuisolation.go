package main

import (
	"context"
	"flag"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"time"

	"github.com/gencore/ngfw/agent/internal/cpuiso"
	"github.com/gencore/ngfw/pkg/hwprofile"
)

// runCPUIsolation isolates the data plane's worker CPUs at run time when the kernel did not get
// this machine's isolation arguments (Secure Boot, OS-10, ADR-0174). gencore-cpu-isolation.service
// runs it as root before VPP starts. It writes what it did to -status.
func runCPUIsolation(args []string, stdout, stderr *os.File) int {
	fs := flag.NewFlagSet("cpu-isolation", flag.ContinueOnError)
	fs.SetOutput(stderr)
	root := fs.String("root", "/", "prefix of /proc and /sys (tests)")
	argsFile := fs.String("args", "/efi/gencore/cmdline", "this machine's kernel arguments, written by first boot")
	status := fs.String("status", "/run/gencore-os/cpu-isolation", "status file")
	if err := fs.Parse(args); err != nil {
		return exitConfig
	}
	proc, err := os.ReadFile(filepath.Join(*root, "proc/cmdline"))
	if err != nil {
		fmt.Fprintln(stderr, "cpu-isolation:", err)
		return exitConfig
	}
	dev, _ := os.ReadFile(*argsFile) // absent: nothing to isolate
	online, err := cpuiso.OnlineCPUs(*root)
	if err != nil {
		fmt.Fprintln(stderr, "cpu-isolation:", err)
		return exitConfig
	}
	plan, err := cpuiso.Decide(string(proc), string(dev), online)
	if err != nil {
		fmt.Fprintln(stderr, "cpu-isolation:", err)
		return exitConfig
	}
	res := cpuiso.Apply(*root, plan, func(unit, cpus string) error {
		ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
		defer cancel()
		out, err := exec.CommandContext(ctx, "systemctl", "set-property", "--runtime", unit, "AllowedCPUs="+cpus).CombinedOutput()
		if err != nil {
			return fmt.Errorf("%v: %s", err, strings.TrimSpace(string(out)))
		}
		return nil
	})
	for _, e := range res.Errors {
		fmt.Fprintln(stderr, "cpu-isolation:", e)
	}
	if err := os.MkdirAll(filepath.Dir(*status), 0o755); err == nil {
		_ = os.WriteFile(*status+".tmp", []byte(res.Status()), 0o644)
		_ = os.Rename(*status+".tmp", *status)
	}
	switch plan.Mode {
	case cpuiso.ModeRuntime:
		fmt.Fprintf(stdout, "worker CPUs %s isolated at run time: services, interrupts and work queues on %s (%d interrupts moved, %d kept by the kernel); not applied: %s\n",
			hwprofile.CoreList(res.Isolated), hwprofile.CoreList(res.Housekeeping), res.IRQsMoved, res.IRQsRefused, strings.Join(res.BootOnly, ", "))
	default:
		fmt.Fprintf(stdout, "CPU isolation: %s\n", plan.Mode)
	}
	return 0
}
