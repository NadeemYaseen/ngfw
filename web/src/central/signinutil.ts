// Helpers of the Sign-in providers page (ADR-0114, ADR-0115).

/** Shortens a fingerprint for display: the first and last 8 hex digits. */
export function shortFingerprint(sha: string): string {
  return sha.length > 20 ? `${sha.slice(0, 8)}…${sha.slice(-8)}` : sha
}

const aaguidRe = /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/i

/** Parses the allow-list text: one AAGUID per line (or comma); null when one is malformed. */
export function parseAAGUIDs(text: string): string[] | null {
  const items = text
    .split(/[\s,]+/)
    .map((s) => s.trim().toLowerCase())
    .filter(Boolean)
  return items.every((s) => aaguidRe.test(s)) ? [...new Set(items)] : null
}
