import type { Network } from '../../api/appconfig'

/** What uses a VRF: interfaces (of every kind) and static routes. A used VRF cannot be deleted. */
export function vrfUsers(net: Network, name: string): string[] {
  const ifaces = [
    ...(net.interfaces ?? []),
    ...(net.vlans ?? []),
    ...(net.bonds ?? []),
    ...(net.bridges ?? []),
  ]
    .filter((i) => i.vrf === name)
    .map((i) => i.name)
  const routes = (net.static_routes ?? []).filter((r) => r.vrf === name).map((r) => r.prefix)
  return [...ifaces, ...routes]
}
