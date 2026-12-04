# PPPoE WAN client (pppd)

DP-13, [ADR-0051](../../docs/adr/0051-pppoe-wan-client.md). pppd (Debian `ppp`, a separate
GPL process) dials in the data-plane namespace on the control tap `gc-pppoe` that the agent
creates in VPP. The agent renders `/etc/ppp/peers/gencore` (`agent/internal/render/pppoe.go`) and
runs the `gencore-pppoe` unit the installer writes.

`pppoe-hook` is pppd's ip-up and ip-down script, installed as `/usr/lib/gencore/pppoe-hook` with
the links `pppoe-up` and `pppoe-down`. On ip-up it removes the session address from the kernel's
`ppp0` (VPP carries the session's traffic) and writes the session to
`/run/gencore/pppoe/<name>.session`; on ip-down it removes the file. The agent's watcher
(`agent/internal/pppoe`) reads it and registers the session in VPP.
