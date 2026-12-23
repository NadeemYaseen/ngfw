package main

import (
	"flag"
	"fmt"
	"os"
	"strings"

	"github.com/gencore/ngfw/pkg/hwprofile"
)

// runHWLayout implements "gencore-agent hwlayout -ports PCI,PCI [-workers LIST | -count N]":
// the software edition's CPU and memory layout (OS-11, pkg/hwprofile.EditionLayout) as shell
// assignments for the installer, with the default count of 2 MiB hugepages (ADR-0084). Warnings
// go to stderr.
func runHWLayout(args []string, stdout, stderr *os.File) int {
	fs := flag.NewFlagSet("hwlayout", flag.ContinueOnError)
	fs.SetOutput(stderr)
	root := fs.String("root", "/", "sysfs/procfs root")
	ports := fs.String("ports", "", "PCI addresses of the data ports, comma-separated")
	workers := fs.String("workers", "", "worker CPUs as the operator set them (VPP_WORKERS), e.g. 1-3")
	count := fs.Int("count", 0, "number of workers to place (default: the tier's, ADR-0084)")
	tier := fs.String("tier", os.Getenv("GENCORE_TIER"), "tier for the default count: edge|enterprise|datacenter|virtual (default: detected)")
	if err := fs.Parse(args); err != nil {
		return exitConfig
	}
	inv, err := hwprofile.Detect(*root)
	if err != nil {
		fmt.Fprintln(stderr, "hwlayout: detect:", err)
		return 1
	}
	var list []int
	if *workers != "" {
		if list, err = hwprofile.ParseCoreList(*workers); err != nil {
			fmt.Fprintln(stderr, "hwlayout:", err)
			return exitConfig
		}
	}
	var pcis []string
	if *ports != "" {
		pcis = strings.Split(*ports, ",")
	}
	t := hwprofile.Tier(*tier)
	switch t {
	case "":
		t = hwprofile.ChooseTier(inv)
	case hwprofile.TierEdge, hwprofile.TierEnterprise, hwprofile.TierDatacenter, hwprofile.TierVirtual:
	default:
		fmt.Fprintf(stderr, "hwlayout: unknown tier %q (edge, enterprise, datacenter or virtual)\n", t)
		return exitConfig
	}
	n := *count
	if n == 0 && len(list) == 0 {
		n = hwprofile.TierWorkers(inv, t, pcis)
	}
	l, err := hwprofile.EditionLayout(inv, pcis, n, list)
	if err != nil {
		fmt.Fprintln(stderr, "hwlayout:", err)
		return exitConfig
	}
	for _, w := range l.Warnings {
		fmt.Fprintln(stderr, "hwlayout: warning:", w)
	}
	clickhouseDefault := "none"
	if hwprofile.RunClickHouse(inv, t) {
		clickhouseDefault = "local"
	}
	isolate := 0
	if l.Isolate {
		isolate = 1
	}
	fmt.Fprintf(stdout, "VPP_MAIN=%d\nVPP_WORKERS=%s\nHOUSEKEEPING=%s\nISOLATE=%d\nNUMA_NODE=%d\nNUMA_NODES=%d\nKERNEL_ARGS='%s'\nHUGEPAGES_DEFAULT=%d\nCLICKHOUSE_DEFAULT=%s\n",
		l.MainCore, hwprofile.CoreList(l.Workers), hwprofile.CoreList(l.Housekeeping), isolate, l.NUMANode, l.NUMANodes, l.KernelArgs,
		hwprofile.HugepagesMB(inv.MemoryMB)/2, clickhouseDefault)
	return exitOK
}
