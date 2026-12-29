// Package cpuiso isolates the data plane's worker CPUs at run time when the kernel command line
// cannot carry this machine's isolation arguments (OS-10, ADR-0174): under Secure Boot the signed
// kernel image's built-in command line is used, so isolcpus, nohz_full, rcu_nocbs and
// irqaffinity from the ESP (gencore/cmdline, written by first boot) never reach the kernel.
//
// What run time can do, and does:
//   - every service, user session and PID 1 are confined to the housekeeping CPUs with cgroup
//     cpusets (AllowedCPUs on system.slice, user.slice and init.scope). VPP runs in its own
//     gencore-dataplane.slice, which keeps every CPU, and pins its workers itself;
//   - interrupts are steered to the housekeeping CPUs (each IRQ's affinity and the default for
//     new ones); managed and per-CPU interrupts refuse, as with irqaffinity=;
//   - unbound kernel work queues run on the housekeeping CPUs.
//
// What it cannot: nohz_full and rcu_nocbs are boot-only, and per-CPU kernel threads stay where
// they are. The workers still lose some cycles to the timer tick and RCU callbacks.
package cpuiso

import (
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"

	"github.com/gencore/ngfw/pkg/hwprofile"
)

// Mode is how the worker CPUs are isolated on this boot.
type Mode string

const (
	// ModeKernel: the kernel command line carries isolcpus (GRUB passed the ESP's arguments).
	ModeKernel Mode = "kernel"
	// ModeRuntime: isolation applied at run time (Secure Boot: the built-in command line).
	ModeRuntime Mode = "runtime"
	// ModeNone: this machine's layout does not isolate (too few CPUs, or CPU_ISOLATION=off).
	ModeNone Mode = "none"
)

// Plan is what to isolate.
type Plan struct {
	Mode         Mode
	Isolated     []int
	Housekeeping []int
	// BootOnly lists the arguments that run time cannot apply (nohz_full, rcu_nocbs).
	BootOnly []string
}

// Decide compares the kernel's command line with this machine's isolation arguments.
func Decide(procCmdline, deviceArgs string, online []int) (Plan, error) {
	if arg(procCmdline, "isolcpus") != "" {
		return Plan{Mode: ModeKernel}, nil
	}
	iso := arg(deviceArgs, "isolcpus")
	if iso == "" {
		return Plan{Mode: ModeNone}, nil
	}
	// isolcpus=[flag,...,]<cpu list>: the flags are words, the list starts at the first digit.
	var list []string
	for f := range strings.SplitSeq(iso, ",") {
		if f != "" && (f[0] >= '0' && f[0] <= '9' || len(list) > 0) {
			list = append(list, f)
		}
	}
	isolated, err := hwprofile.ParseCoreList(strings.Join(list, ","))
	if err != nil {
		return Plan{}, fmt.Errorf("isolcpus=%s: %w", iso, err)
	}
	var hk []int
	if a := arg(deviceArgs, "irqaffinity"); a != "" {
		if hk, err = hwprofile.ParseCoreList(a); err != nil {
			return Plan{}, fmt.Errorf("irqaffinity=%s: %w", a, err)
		}
	} else {
		for _, c := range online {
			if !slices.Contains(isolated, c) {
				hk = append(hk, c)
			}
		}
	}
	hk = slices.DeleteFunc(hk, func(c int) bool { return !slices.Contains(online, c) || slices.Contains(isolated, c) })
	if len(hk) == 0 {
		return Plan{}, fmt.Errorf("no housekeeping CPU left outside %s", hwprofile.CoreList(isolated))
	}
	p := Plan{Mode: ModeRuntime, Isolated: isolated, Housekeeping: hk}
	for _, a := range []string{"nohz_full", "rcu_nocbs"} {
		if arg(deviceArgs, a) != "" {
			p.BootOnly = append(p.BootOnly, a)
		}
	}
	return p, nil
}

// arg returns the value of name=value on a command line ("" when absent).
func arg(cmdline, name string) string {
	for f := range strings.FieldsSeq(cmdline) {
		if v, ok := strings.CutPrefix(f, name+"="); ok {
			return v
		}
	}
	return ""
}

// Mask formats CPUs as the kernel's cpumask: hexadecimal, in comma-separated 32-bit groups.
func Mask(cpus []int) string {
	if len(cpus) == 0 {
		return "0"
	}
	words := make([]uint32, slices.Max(cpus)/32+1)
	for _, c := range cpus {
		words[c/32] |= 1 << (c % 32)
	}
	parts := []string{fmt.Sprintf("%x", words[len(words)-1])}
	for i := len(words) - 2; i >= 0; i-- {
		parts = append(parts, fmt.Sprintf("%08x", words[i]))
	}
	return strings.Join(parts, ",")
}

// Result is what Apply did; it is written to the status file.
type Result struct {
	Plan
	IRQsMoved, IRQsRefused int
	Errors                 []string
}

// Units are confined to the housekeeping CPUs; gencore-dataplane.slice (VPP) is not.
var Units = []string{"system.slice", "user.slice", "init.scope"}

// Apply confines units, interrupts and unbound work queues to the housekeeping CPUs. root
// prefixes /proc and /sys (tests); setCPUs sets a unit's AllowedCPUs (systemctl set-property
// --runtime). Failures are collected, not fatal: partial isolation beats none.
func Apply(root string, p Plan, setCPUs func(unit, cpus string) error) Result {
	r := Result{Plan: p}
	if p.Mode != ModeRuntime {
		return r
	}
	hk := hwprofile.CoreList(p.Housekeeping)
	for _, u := range Units {
		if err := setCPUs(u, hk); err != nil {
			r.Errors = append(r.Errors, fmt.Sprintf("%s: %v", u, err))
		}
	}
	irq := filepath.Join(root, "proc/irq")
	if err := os.WriteFile(filepath.Join(irq, "default_smp_affinity"), []byte(Mask(p.Housekeeping)), 0); err != nil {
		r.Errors = append(r.Errors, fmt.Sprintf("default IRQ affinity: %v", err))
	}
	entries, _ := os.ReadDir(irq)
	for _, e := range entries {
		if _, err := strconv.Atoi(e.Name()); err != nil || !e.IsDir() {
			continue
		}
		// Managed and per-CPU interrupts refuse (EIO, EINVAL): the kernel keeps them, as it
		// does with irqaffinity=.
		if err := os.WriteFile(filepath.Join(irq, e.Name(), "smp_affinity_list"), []byte(hk), 0); err != nil {
			r.IRQsRefused++
		} else {
			r.IRQsMoved++
		}
	}
	wq := filepath.Join(root, "sys/devices/virtual/workqueue/cpumask")
	if _, err := os.Stat(wq); err == nil {
		if err := os.WriteFile(wq, []byte(Mask(p.Housekeeping)), 0); err != nil {
			r.Errors = append(r.Errors, fmt.Sprintf("work queues: %v", err))
		}
	}
	return r
}

// Status renders the status file (KEY=value lines, read by the agent and the self-test).
func (r Result) Status() string {
	var b strings.Builder
	fmt.Fprintf(&b, "MODE=%s\n", r.Mode)
	if r.Mode == ModeRuntime {
		fmt.Fprintf(&b, "ISOLATED=%s\nHOUSEKEEPING=%s\nIRQS_MOVED=%d\nIRQS_REFUSED=%d\n", hwprofile.CoreList(r.Isolated), hwprofile.CoreList(r.Housekeeping), r.IRQsMoved, r.IRQsRefused)
		fmt.Fprintf(&b, "NOT_APPLIED=%s\n", strings.Join(r.BootOnly, ","))
		fmt.Fprintf(&b, "ERRORS=%d\n", len(r.Errors))
	}
	return b.String()
}

// ReadMode reads the status file's MODE ("" when absent: not GencoreOS, or not run yet).
func ReadMode(file string) (Mode, map[string]string) {
	b, err := os.ReadFile(file)
	if err != nil {
		return "", nil
	}
	kv := map[string]string{}
	for line := range strings.SplitSeq(string(b), "\n") {
		if k, v, ok := strings.Cut(line, "="); ok {
			kv[k] = v
		}
	}
	return Mode(kv["MODE"]), kv
}

// OnlineCPUs reads root/sys/devices/system/cpu/online.
func OnlineCPUs(root string) ([]int, error) {
	b, err := os.ReadFile(filepath.Join(root, "sys/devices/system/cpu/online"))
	if err != nil {
		return nil, err
	}
	return hwprofile.ParseCoreList(strings.TrimSpace(string(b)))
}
