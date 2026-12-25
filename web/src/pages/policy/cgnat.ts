/** CGNAT block arithmetic (FW-11, ADR-0140), as det44 and pkg/policy compute it: a subscriber
 *  prefix /i onto a pool /o shares each pool address among 2^(o-i) subscribers, each with
 *  64512 / 2^(o-i) ports from port 1024. */
export const CGNAT_PORTS = 65535 - 1023
export const CGNAT_MAX_RATIO = 1024

export type CgnatBlock =
  | { ok: true; ratio: number; ports: number }
  | { ok: false; reason: 'pool_too_big' | 'ratio_too_high' }

/** The bits of a single IPv4 prefix ("100.64.0.0/22" → 22); undefined otherwise. */
export function prefixBits(p: string | undefined): number | undefined {
  const m = /^(\d{1,3})\.(\d{1,3})\.(\d{1,3})\.(\d{1,3})\/(\d{1,2})$/.exec((p ?? '').trim())
  if (!m) return undefined
  const bits = Number(m[5])
  if (bits > 32 || m.slice(1, 5).some((o) => Number(o) > 255)) return undefined
  return bits
}

export function cgnatBlock(inside: number, outside: number): CgnatBlock {
  if (outside < inside) return { ok: false, reason: 'pool_too_big' }
  const ratio = 2 ** (outside - inside)
  if (ratio > CGNAT_MAX_RATIO) return { ok: false, reason: 'ratio_too_high' }
  return { ok: true, ratio, ports: CGNAT_PORTS / ratio }
}

/** Parses a lookup query: "a.b.c.d" (a subscriber) or "a.b.c.d:port" (a public endpoint). */
export function parseLookup(
  q: string,
): { subscriber: string } | { address: string; port: string } | undefined {
  const m = /^(\d{1,3}(?:\.\d{1,3}){3})(?::(\d{1,5}))?$/.exec(q.trim())
  if (!m || m[1].split('.').some((o) => Number(o) > 255)) return undefined
  if (m[2] === undefined) return { subscriber: m[1] }
  if (Number(m[2]) > 65535) return undefined
  return { address: m[1], port: m[2] }
}
