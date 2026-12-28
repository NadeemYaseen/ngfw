package main

import (
	"context"
	"log/slog"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync/atomic"

	"github.com/gencore/ngfw/agent/internal/agentcfg"
	"github.com/gencore/ngfw/agent/internal/configstore"
	"github.com/gencore/ngfw/agent/internal/render"
	"github.com/gencore/ngfw/agent/internal/snmp"
	"github.com/gencore/ngfw/agent/internal/vppconn"
	"github.com/gencore/ngfw/agent/internal/vpprender"
)

// startSNMP runs the AgentX subagent that serves IF-MIB to snmpd (ENG-06, ADR-0080). It only
// talks to snmpd while SNMP is on; otherwise it retries the socket every 30 s.
func startSNMP(ctx context.Context, cfg agentcfg.Config, log *slog.Logger, store *configstore.Store, dp *dataplaneLink, stats *vppconn.Stats) {
	idx, err := snmp.OpenIndexStore(filepath.Join(cfg.DataDir, "snmp-ifindex.json"))
	if err != nil {
		log.Warn("SNMP interface indexes cannot be read; SNMP serves no interfaces", "err", err)
		return
	}
	ports := map[string]vpprender.Port{}
	afPacket := map[string]bool{}
	for name, p := range cfg.Dataplane.Ports {
		ports[name] = vpprender.Port{Device: p.Device, Host: p.Host, XDP: p.Driver == "af_xdp"}
		if p.Host != "" {
			afPacket[p.Host] = true
		}
	}
	var warned atomic.Bool
	source := func(ctx context.Context) ([]snmp.VarBind, error) {
		var rows []snmp.Interface
		if dp != nil {
			if g := dp.current.Load(); g != nil {
				// While VPP is down, the host's interfaces are still served.
				if inv, err := g.Inventory(ctx); err == nil {
					ctrs, err := stats.InterfaceCounters(ctx)
					if err != nil {
						log.Debug("snmp: VPP counters unavailable", "err", err)
					}
					running, _ := store.Running()
					rows = snmp.DataplaneRows(inv, ctrs, ports, running)
				}
			}
		}
		taken := map[string]bool{}
		for _, r := range rows {
			taken[r.Name] = true
		}
		rows = append(rows, snmp.HostRows("/sys/class/net", func(n string) bool { return taken[n] || afPacket[n] })...)
		index := func(name string) int32 {
			i, err := idx.Index(name)
			if err != nil && !warned.Swap(true) {
				log.Warn("SNMP interface index not saved; it may change after a restart", "interface", name, "err", err)
			}
			return i
		}
		slices.SortFunc(rows, func(a, b snmp.Interface) int { return strings.Compare(a.Name, b.Name) })
		return snmp.IFMIB(rows, index), nil
	}
	sa := snmp.New(snmp.Options{Socket: render.SNMPDAgentXSocket, Subtrees: snmp.IFMIBTrees, Source: source, Logger: log})
	go sa.Run(ctx)
}

// machineID is the host's /etc/machine-id (the SNMP engine ID's seed), "" when unreadable.
func machineID() string {
	b, _ := os.ReadFile("/etc/machine-id")
	return strings.TrimSpace(string(b))
}
