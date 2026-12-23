package hwprofile

import (
	"fmt"
	"io"
	"os"
	"strconv"
	"strings"
	"text/template"
)

// StartupData is the view passed to dataplane/startup.conf.tmpl.
type StartupData struct {
	MainCore    int
	WorkerCores string // VPP corelist syntax, e.g. "2-5,8"
	HugepageMB  int
	Devices     []DevicePlan
	Plugins     []string
}

// CoreList renders ints as a compact VPP/kernel style list ("2-5,8").
func CoreList(ids []int) string {
	if len(ids) == 0 {
		return ""
	}
	var parts []string
	start, prev := ids[0], ids[0]
	flush := func() {
		if start == prev {
			parts = append(parts, strconv.Itoa(start))
		} else {
			parts = append(parts, fmt.Sprintf("%d-%d", start, prev))
		}
	}
	for _, id := range ids[1:] {
		if id == prev+1 {
			prev = id
			continue
		}
		flush()
		start, prev = id, id
	}
	flush()
	return strings.Join(parts, ",")
}

// LoadPlugins reads a plugins.allowlist file (one .so per line, # comments).
func LoadPlugins(path string) ([]string, error) {
	b, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	var out []string
	for _, line := range strings.Split(string(b), "\n") {
		line = strings.TrimSpace(line)
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		out = append(out, line)
	}
	return out, nil
}

// RenderStartup renders the startup.conf template with the plan.
func RenderStartup(w io.Writer, tmplPath string, p Plan, plugins []string) error {
	t, err := template.ParseFiles(tmplPath)
	if err != nil {
		return err
	}
	// Only DPDK devices go in the dpdk {} stanza; rdma/virtio/af_xdp are created via API by the agent.
	var dpdk []DevicePlan
	for _, d := range p.Devices {
		if d.Driver == "dpdk" {
			dpdk = append(dpdk, d)
		}
	}
	return t.Execute(w, StartupData{
		MainCore:    p.MainCore,
		WorkerCores: CoreList(p.VPPWorkers),
		HugepageMB:  p.HugepageMB,
		Devices:     dpdk,
		Plugins:     plugins,
	})
}

// KernelCmdline returns the boot parameters implied by the plan (OS-02).
func KernelCmdline(p Plan) string {
	hp := "2M"
	if p.HugepageSizeKB == 1048576 {
		hp = "1G"
	}
	n := 0
	if p.HugepageSizeKB > 0 {
		n = p.HugepageMB / (p.HugepageSizeKB / 1024)
	}
	parts := []string{
		"default_hugepagesz=" + hp, "hugepagesz=" + hp, "hugepages=" + strconv.Itoa(n),
		"intel_iommu=on", "iommu=pt",
	}
	// The layout decides whether the workers are isolated (ADR-0053: two CPUs must stay).
	if p.KernelArgs != "" {
		parts = append(parts, p.KernelArgs)
	}
	return strings.Join(parts, " ")
}
