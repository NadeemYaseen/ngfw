import type { Contact } from './types'

/** Splits CSV text (RFC 4180; comma, semicolon or tab, taken from the first line). */
export function parseCSV(text: string): string[][] {
  const s = text.replace(/^\uFEFF/, '')
  const head = s.split(/\r?\n/, 1)[0]
  const sep = [',', ';', '\t'].sort((a, b) => head.split(b).length - head.split(a).length)[0]
  const rows: string[][] = []
  let row: string[] = []
  let cell = ''
  let quoted = false
  for (let i = 0; i < s.length; i++) {
    const c = s[i]
    if (quoted) {
      if (c === '"' && s[i + 1] === '"') {
        cell += '"'
        i++
      } else if (c === '"') quoted = false
      else cell += c
    } else if (c === '"' && cell === '') quoted = true
    else if (c === sep) {
      row.push(cell)
      cell = ''
    } else if (c === '\n' || c === '\r') {
      if (c === '\r' && s[i + 1] === '\n') i++
      row.push(cell)
      rows.push(row)
      row = []
      cell = ''
    } else cell += c
  }
  if (cell || row.length) rows.push([...row, cell])
  return rows.filter((r) => r.some((v) => v.trim()))
}

const COLUMNS: Record<string, 'user' | Exclude<keyof Contact, 'disabled'>> = {
  user: 'user',
  username: 'user',
  subscriber: 'user',
  login: 'user',
  name: 'name',
  customer: 'name',
  'full name': 'name',
  phone: 'phone',
  mobile: 'phone',
  email: 'email',
  'e-mail': 'email',
  address: 'address',
  id: 'id',
  cnic: 'id',
  'customer number': 'id',
  note: 'note',
  notes: 'note',
}

/** Reads customers from CSV with a header line; throws a message people can act on. */
export function contactsFromCSV(text: string, missing: string): Record<string, Contact> {
  const [head, ...rows] = parseCSV(text)
  const cols = (head ?? []).map((h) => COLUMNS[h.trim().toLowerCase()])
  const user = cols.indexOf('user')
  if (user < 0) throw new Error(missing)
  const out: Record<string, Contact> = {}
  for (const r of rows) {
    const name = r[user]?.trim()
    if (!name) continue
    const c: Contact = {}
    cols.forEach((k, i) => {
      if (k && k !== 'user' && r[i]?.trim()) c[k] = r[i].trim()
    })
    out[name] = c
  }
  return out
}
