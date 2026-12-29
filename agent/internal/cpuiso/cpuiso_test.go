package cpuiso

import (
	"errors"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
)

const args = "isolcpus=managed_irq,domain,2-5 nohz_full=2-5 rcu_nocbs=2-5 irqaffinity=0-1"

func TestDecide(t *testing.T) {
	online := []int{0, 1, 2, 3, 4, 5, 6, 7}
	cases := []struct {
		name, proc, dev string
		want            Mode
		iso, hk         []int
	}{
		{"kernel applied it", "BOOT_IMAGE=x " + args, args, ModeKernel, nil, nil},
		{"layout does not isolate", "root=x", "", ModeNone, nil, nil},
		{"secure boot", "root=x roothash=y", args, ModeRuntime, []int{2, 3, 4, 5}, []int{0, 1}},
		{"no irqaffinity: the rest", "root=x", "isolcpus=2-3,6", ModeRuntime, []int{2, 3, 6}, []int{0, 1, 4, 5, 7}},
		{"plain list", "", "isolcpus=4,5", ModeRuntime, []int{4, 5}, []int{0, 1, 2, 3, 6, 7}},
	}
	for _, c := range cases {
		p, err := Decide(c.proc, c.dev, online)
		if err != nil || p.Mode != c.want || !slices.Equal(p.Isolated, c.iso) || !slices.Equal(p.Housekeeping, c.hk) {
			t.Errorf("%s: %+v %v", c.name, p, err)
		}
	}
	if p, _ := Decide("", args, online); !slices.Equal(p.BootOnly, []string{"nohz_full", "rcu_nocbs"}) {
		t.Errorf("boot-only: %v", p.BootOnly)
	}
	if _, err := Decide("", "isolcpus=0-7", online); err == nil {
		t.Error("isolating every CPU accepted")
	}
	if _, err := Decide("", "isolcpus=domain,x-y", online); err == nil {
		t.Error("a malformed list accepted")
	}
}

func TestMask(t *testing.T) {
	for _, c := range []struct {
		cpus []int
		want string
	}{{[]int{0, 1}, "3"}, {[]int{0, 33}, "2,00000001"}, {[]int{4, 5, 6, 7}, "f0"}, {nil, "0"}} {
		if got := Mask(c.cpus); got != c.want {
			t.Errorf("%v: %q, want %q", c.cpus, got, c.want)
		}
	}
}

func TestApply(t *testing.T) {
	root := t.TempDir()
	irq := filepath.Join(root, "proc/irq")
	for _, n := range []string{"1", "24", "30"} {
		if err := os.MkdirAll(filepath.Join(irq, n), 0o755); err != nil {
			t.Fatal(err)
		}
		_ = os.WriteFile(filepath.Join(irq, n, "smp_affinity_list"), []byte("0-7"), 0o644)
	}
	// A managed interrupt refuses: its file is read-only here.
	_ = os.Chmod(filepath.Join(irq, "30", "smp_affinity_list"), 0o444)
	_ = os.WriteFile(filepath.Join(irq, "default_smp_affinity"), []byte("ff"), 0o644)
	wq := filepath.Join(root, "sys/devices/virtual/workqueue")
	_ = os.MkdirAll(wq, 0o755)
	_ = os.WriteFile(filepath.Join(wq, "cpumask"), []byte("ff"), 0o644)

	p, _ := Decide("root=x", args, []int{0, 1, 2, 3, 4, 5, 6, 7})
	set := map[string]string{}
	r := Apply(root, p, func(u, cpus string) error {
		if u == "init.scope" {
			return errors.New("refused")
		}
		set[u] = cpus
		return nil
	})
	if set["system.slice"] != "0-1" || set["user.slice"] != "0-1" || len(r.Errors) != 1 {
		t.Fatalf("units %v, errors %v", set, r.Errors)
	}
	read := func(p string) string { b, _ := os.ReadFile(p); return string(b) }
	if read(filepath.Join(irq, "24", "smp_affinity_list")) != "0-1" || read(filepath.Join(irq, "default_smp_affinity")) != "3" || read(filepath.Join(wq, "cpumask")) != "3" {
		t.Fatal("interrupts or work queues not moved")
	}
	if os.Geteuid() != 0 && (r.IRQsMoved != 2 || r.IRQsRefused != 1) {
		t.Fatalf("moved %d refused %d", r.IRQsMoved, r.IRQsRefused)
	}
	st := r.Status()
	for _, want := range []string{"MODE=runtime", "ISOLATED=2-5", "HOUSEKEEPING=0-1", "NOT_APPLIED=nohz_full,rcu_nocbs", "ERRORS=1"} {
		if !strings.Contains(st, want) {
			t.Errorf("status lacks %s:\n%s", want, st)
		}
	}
	f := filepath.Join(root, "status")
	_ = os.WriteFile(f, []byte(st), 0o644)
	if m, kv := ReadMode(f); m != ModeRuntime || kv["ISOLATED"] != "2-5" {
		t.Errorf("read back %s %v", m, kv)
	}
	// Nothing to do in the other modes.
	if r := Apply(root, Plan{Mode: ModeKernel}, nil); r.Status() != "MODE=kernel\n" {
		t.Errorf("kernel mode: %q", r.Status())
	}
}
