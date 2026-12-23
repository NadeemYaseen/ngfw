import type { BGPPrefixMatch } from '../../api/appconfig'

/** One accepted prefix per line: "10.0.0.0/8" (exactly) or "10.0.0.0/8 le 24" (up to /24). */
export function prefixesToText(list?: BGPPrefixMatch[]): string {
  return (list ?? [])
    .map((m) => (m.max_length ? `${m.prefix} le ${m.max_length}` : m.prefix))
    .join('\n')
}

export interface ParsedPrefixes {
  list: BGPPrefixMatch[]
  /** The first line that is not well formed, with the reason. */
  error?: { line: string; reason: 'format' | 'length' }
}

const V4 = /^(\d{1,3})(\.\d{1,3}){3}\/(\d{1,2})$/
const V6 = /^[0-9a-fA-F:]+:[0-9a-fA-F:]*\/(\d{1,3})$/

/** Parses the prefix list; the agent checks the addresses fully, this catches typing errors. */
export function textToPrefixes(text: string): ParsedPrefixes {
  const list: BGPPrefixMatch[] = []
  for (const raw of text.split('\n')) {
    const line = raw.trim()
    if (!line) continue
    const m = /^(\S+)(?:\s+le\s+(\d+))?$/.exec(line)
    const v4 = m && V4.exec(m[1])
    const v6 = m && !v4 && V6.exec(m[1])
    if (!m || (!v4 && !v6)) return { list, error: { line, reason: 'format' } }
    const bits = Number(v4 ? v4[3] : (v6 as RegExpExecArray)[1])
    const max = v4 ? 32 : 128
    const le = m[2] === undefined ? undefined : Number(m[2])
    if (bits > max || (le !== undefined && (le < bits || le > max)))
      return { list, error: { line, reason: 'length' } }
    list.push(le !== undefined && le !== bits ? { prefix: m[1], max_length: le } : { prefix: m[1] })
  }
  return { list }
}
