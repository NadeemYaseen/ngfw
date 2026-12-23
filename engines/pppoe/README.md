# PPPoE: WAN client (pppd) and server (pppoe-server)

DP-13, [ADR-0051](../../docs/adr/0051-pppoe-wan-client.md). pppd (Debian `ppp`, a separate
GPL process) dials in the data-plane namespace on the control tap `gc-pppoe` that the agent
creates in VPP. The agent renders `/etc/ppp/peers/gencore` (`agent/internal/render/pppoe.go`) and
runs the `gencore-pppoe` unit the installer writes.

`pppoe-hook` is pppd's ip-up and ip-down script, installed as `/usr/lib/gencore/pppoe-hook` with
the links `pppoe-up` and `pppoe-down`. On ip-up it removes the session address from the kernel's
`ppp0` (VPP carries the session's traffic) and writes the session to
`/run/gencore/pppoe/<name>.session`; on ip-down it removes the file. The agent's watcher
(`agent/internal/pppoe`) reads it and registers the session in VPP.

## PPPoE server

DP-17, [ADR-0092](../../docs/adr/0092-pppoe-server.md). rp-pppoe's `pppoe-server` (Debian
`pppoe`, a separate GPL process) answers discovery on the control tap `gc-pppoes` in the
data-plane namespace; VPP's pppoe plugin hands it the PPPoE control frames of the served
interfaces (patch 0009). It starts one pppd per subscriber. pppd's `radius.so` plugin asks the
agent's RADIUS service (`agent/internal/pppoesrv`, 127.0.0.1:18120/18130 in the namespace),
which checks the user against the network user directory and assigns the address and profile.
The agent renders `/etc/gencore/pppoe-server/` (`agent/internal/render/pppoeserver.go`): pppd's
options, the radius plugin's `radiusclient.conf`, `servers` (the shared secret, 0600) and the
`args` file of the `gencore-pppoe-server` unit.

`pppoe-server-hook` is the subscribers' pppd ip-up and ip-down script, installed as
`/usr/lib/gencore/pppoe-server-hook` with the links `pppoe-server-up` and `pppoe-server-down`.
It writes `/run/gencore/pppoe-server/<pppN>.session` (user, client MAC, address, pppd's PID);
the agent reads it and adds the session to VPP. `radius-dictionary` is installed as
`/usr/share/gencore/pppoe/radius-dictionary`: every attribute the plugin sends or the agent
returns.
