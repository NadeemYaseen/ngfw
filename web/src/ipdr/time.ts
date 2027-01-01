// Times in the portal's time zone, which may differ from the browser's: a request names local
// times of the operator's country, wherever the person answering it sits.

const parts = new Map<string, Intl.DateTimeFormat>()

function fields(ms: number, tz: string): number[] {
  let f = parts.get(tz)
  if (!f) {
    f = new Intl.DateTimeFormat('en-GB', {
      timeZone: tz,
      hourCycle: 'h23',
      year: 'numeric',
      month: '2-digit',
      day: '2-digit',
      hour: '2-digit',
      minute: '2-digit',
      second: '2-digit',
    })
    parts.set(tz, f)
  }
  const p = Object.fromEntries(f.formatToParts(ms).map((x) => [x.type, x.value]))
  return [p.year, p.month, p.day, p.hour, p.minute, p.second].map(Number)
}

/** The value of a datetime-local input for a moment. */
export function toInput(ms: number | undefined, tz: string): string {
  if (!ms) return ''
  const [y, mo, d, h, mi, s] = fields(ms, tz)
  const p = (n: number) => String(n).padStart(2, '0')
  return `${y}-${p(mo)}-${p(d)}T${p(h)}:${p(mi)}:${p(s)}`
}

/** The moment a datetime-local value means in tz (undefined: empty or not a time). */
export function fromInput(v: string, tz: string): number | undefined {
  const m = /^(\d{4})-(\d\d)-(\d\d)T(\d\d):(\d\d)(?::(\d\d))?/.exec(v)
  if (!m) return undefined
  const want = Date.UTC(+m[1], +m[2] - 1, +m[3], +m[4], +m[5], +(m[6] ?? 0))
  // The zone's offset is that at the moment itself, so a second round settles clock changes.
  let ms = want
  for (let i = 0; i < 2; i++) {
    const [y, mo, d, h, mi, s] = fields(ms, tz)
    ms += want - Date.UTC(y, mo - 1, d, h, mi, s)
  }
  return ms
}

const shown = new Map<string, Intl.DateTimeFormat>()

/** "2027-01-01 14:05:09" in tz; "—" for 0. */
export function showTime(ms: number | undefined, tz: string): string {
  return ms ? toInput(ms, tz).replace('T', ' ') : '—'
}

/** The zone's short name now, e.g. GMT+5. */
export function zoneName(tz: string): string {
  let f = shown.get(tz)
  if (!f) {
    f = new Intl.DateTimeFormat('en', { timeZone: tz, timeZoneName: 'short' })
    shown.set(tz, f)
  }
  return f.formatToParts(0).find((p) => p.type === 'timeZoneName')?.value ?? tz
}
