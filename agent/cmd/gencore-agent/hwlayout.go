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
// assignments for the installer. Warnings go to stderr.
func runHWLayout(args []string, stdout, stderr *os.File) int {
	fs := flag.NewFlagSet("hwlayout", flag.ContinueOnError)
	fs.SetOutput(stderr)
	root := fs.String("root", "/", "sysfs/procfs root")
	ports := fs.String("ports", "", "PCI addresses of the data ports, comma-separated")
	workers := fs.String("workers", "", "worker CPUs as the operator set them (VPP_WORKERS), e.g. 1-3")
	count := fs.Int("count", 0, "number of workers to place (default: by the number of CPUs)")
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
	l, err := hwprofile.EditionLayout(inv, pcis, *count, list)
	if err != nil {
		fmt.Fprintln(stderr, "hwlayout:", err)
		return exitConfig
	}
	for _, w := range l.Warnings {
		fmt.Fprintln(stderr, "hwlayout: warning:", w)
	}
	isolate := 0
	if l.Isolate {
		isolate = 1
	}
	fmt.Fprintf(stdout, "VPP_MAIN=%d\nVPP_WORKERS=%s\nHOUSEKEEPING=%s\nISOLATE=%d\nNUMA_NODE=%d\nNUMA_NODES=%d\nKERNEL_ARGS='%s'\n",
		l.MainCore, hwprofile.CoreList(l.Workers), hwprofile.CoreList(l.Housekeeping), isolate, l.NUMANode, l.NUMANodes, l.KernelArgs)
	return exitOK
}
