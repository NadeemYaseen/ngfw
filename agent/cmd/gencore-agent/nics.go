package main

import (
	"encoding/json"
	"flag"
	"fmt"
	"os"
	"text/tabwriter"

	"github.com/gencore/ngfw/pkg/hwprofile"
)

// runNICs implements "gencore-agent nics [-json] [-binding PCI]" (OS-07, ADR-0179): the machine's
// network cards against the NIC driver matrix, so an administrator sees before installing which
// ports the data plane can take and how. -binding prints only how the installer gives that port
// to the data plane: vfio-pci, kernel or af_xdp.
func runNICs(args []string, stdout, stderr *os.File) int {
	fs := flag.NewFlagSet("nics", flag.ContinueOnError)
	fs.SetOutput(stderr)
	root := fs.String("root", "/", "sysfs root")
	asJSON := fs.Bool("json", false, "machine-readable output")
	binding := fs.String("binding", "", "print only the binding of this PCI address")
	if err := fs.Parse(args); err != nil {
		return exitConfig
	}
	inv, err := hwprofile.Detect(*root)
	if err != nil {
		fmt.Fprintln(stderr, "nics: detect:", err)
		return 1
	}
	var rows []hwprofile.NICSupport
	for _, d := range inv.Devices {
		s := hwprofile.LookupNIC(d)
		if *binding != "" {
			if d.PCI == *binding {
				fmt.Fprintln(stdout, s.Binding)
				return 0
			}
			continue
		}
		rows = append(rows, s)
	}
	if *binding != "" {
		fmt.Fprintf(stderr, "nics: no network device at %s\n", *binding)
		return exitConfig
	}
	if *asJSON {
		e := json.NewEncoder(stdout)
		e.SetIndent("", "  ")
		if err := e.Encode(rows); err != nil {
			return 1
		}
		return 0
	}
	w := tabwriter.NewWriter(stdout, 0, 0, 2, ' ', 0)
	fmt.Fprintln(w, "PCI\tKERNEL DRIVER\tINTERFACE\tNUMA\tCARDS\tDATA PLANE\tSTATUS")
	for _, s := range rows {
		cards, dp, status := "unknown", "AF_XDP on the kernel driver (lower packet rate)", string(hwprofile.Fallback)
		if s.Family == nil && s.Binding == hwprofile.BindVFIO {
			cards, dp, status = "(already on vfio-pci)", "DPDK (vfio-pci)", "-"
		}
		if f := s.Family; f != nil {
			cards, status = f.Cards, string(f.Validation)
			switch s.Binding {
			case hwprofile.BindVFIO:
				dp = "DPDK " + f.DPDKDriver + " (vfio-pci)"
			case hwprofile.BindKernel:
				dp = "DPDK " + f.DPDKDriver + " (stays on " + f.KernelDriver + ")"
			}
		}
		ifName := s.Device.IfName
		if ifName == "" {
			ifName = "-"
		}
		fmt.Fprintf(w, "%s\t%s\t%s\t%d\t%s\t%s\t%s\n", s.Device.PCI, s.Device.Driver, ifName, s.Device.NUMANode, cards, dp, status)
	}
	if err := w.Flush(); err != nil {
		return 1
	}
	fmt.Fprintln(stdout, "\nvalidated: tested by Gencore; supported: DPDK's driver is in the build, not yet tested by Gencore;")
	fmt.Fprintln(stdout, "fallback: no DPDK driver, the port runs with AF_XDP. Guide, section 2.1.")
	return 0
}
