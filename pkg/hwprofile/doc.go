// Package hwprofile detects the appliance hardware (CPU topology, NUMA, memory,
// network devices) and plans how cores, hugepages and NIC queues are split between
// the VPP data plane, Suricata and the service plane for a given tier (DP-02 / OS-05).
//
// The plan is deterministic for a given Inventory and Tier so that the agent can
// re-render dataplane/startup.conf.tmpl and Suricata's CPU affinity identically on
// every boot. Detection reads /proc and /sys through a configurable root so tests
// can use fixtures.
package hwprofile
