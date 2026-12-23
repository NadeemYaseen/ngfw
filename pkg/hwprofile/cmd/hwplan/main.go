// Command hwplan detects appliance hardware and prints the resource plan, the rendered
// VPP startup.conf, or the kernel command line fragment (DP-02 / OS-02 helper).
//
//	hwplan [-root /] [-tier edge|enterprise|datacenter|virtual] [-ports PCI,PCI] [-workers LIST] plan|startup|cmdline|inventory
package main

import (
	"encoding/json"
	"flag"
	"fmt"
	"os"
	"strings"

	"github.com/gencore/ngfw/pkg/hwprofile"
)

func main() {
	root := flag.String("root", "/", "sysfs/procfs root (for testing with fixtures)")
	tier := flag.String("tier", "", "force tier: edge|enterprise|datacenter|virtual (default: auto)")
	ports := flag.String("ports", "", "PCI addresses of the data ports, comma-separated")
	workers := flag.String("workers", "", "worker CPUs as set (VPP_WORKERS), e.g. 1-3")
	tmpl := flag.String("template", "/usr/share/gencore/startup.conf.tmpl", "startup.conf template path")
	plugins := flag.String("plugins", "/usr/share/gencore/plugins.allowlist", "plugin allowlist path")
	flag.Usage = func() {
		fmt.Fprintf(os.Stderr, "usage: hwplan [flags] inventory|plan|startup|cmdline\n")
		flag.PrintDefaults()
	}
	flag.Parse()
	if flag.NArg() != 1 {
		flag.Usage()
		os.Exit(2)
	}
	inv, err := hwprofile.Detect(*root)
	if err != nil {
		fail("detect: %v", err)
	}
	enc := json.NewEncoder(os.Stdout)
	enc.SetIndent("", "  ")
	switch flag.Arg(0) {
	case "inventory":
		_ = enc.Encode(inv)
		return
	}
	var list []int
	if *workers != "" {
		if list, err = hwprofile.ParseCoreList(*workers); err != nil {
			fail("%v", err)
		}
	}
	var pcis []string
	if *ports != "" {
		pcis = strings.Split(*ports, ",")
	}
	plan, err := hwprofile.MakePlan(inv, hwprofile.Tier(*tier), pcis, list)
	if err != nil {
		fail("plan: %v", err)
	}
	switch flag.Arg(0) {
	case "plan":
		_ = enc.Encode(plan)
	case "cmdline":
		fmt.Println(hwprofile.KernelCmdline(plan))
	case "startup":
		pl, err := hwprofile.LoadPlugins(*plugins)
		if err != nil {
			fail("plugins: %v", err)
		}
		if err := hwprofile.RenderStartup(os.Stdout, *tmpl, plan, pl); err != nil {
			fail("render: %v", err)
		}
	default:
		flag.Usage()
		os.Exit(2)
	}
	for _, w := range plan.Warnings {
		fmt.Fprintln(os.Stderr, "warning:", w)
	}
}

func fail(format string, a ...any) {
	fmt.Fprintf(os.Stderr, "hwplan: "+format+"\n", a...)
	os.Exit(1)
}
