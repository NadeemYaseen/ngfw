// The IPDR service's JSON (pkg/ipdr, ADR-0183). Times are unix milliseconds.

export type Kind = 'public' | 'private' | 'user' | 'mac' | 'destination'

export interface Request {
  kind: Kind
  address?: string
  port?: number
  proto?: string
  at?: number
  until?: number
  from?: number
  to?: number
  dst?: string
  dst_port?: number
  user?: string
  mac?: string
  window?: number
  ref?: string
}

export interface Contact {
  name?: string
  phone?: string
  email?: string
  address?: string
  id?: string
  note?: string
  disabled?: boolean
}

export interface Login {
  device_id: string
  device: string
  login_id: string
  user: string
  mac: string
  address: string
  prefix6?: string
  pd6?: string
  source: string
  nas: string
  nas_port?: string
  profile?: string
  hostname?: string
  start: number
  stop: number
  last_seen: number
  start_exact: boolean
  stop_cause?: string
  bytes_in: number
  bytes_out: number
}

export interface Candidate {
  device_id: string
  device: string
  method: 'nat_log' | 'port_block' | 'deterministic' | 'login'
  certainty: 'exact' | 'near' | 'likely'
  user: string
  mac: string
  hostname: string
  inside: string
  inside_port?: number
  public?: string
  public_port?: number
  first_port?: number
  last_port?: number
  proto?: number
  dst?: string
  dst_port?: number
  sni?: string
  start: number
  end: number
  login?: Login
  contact?: Contact
  flags?: string[]
}

export interface DestinationUser {
  device_id: string
  device: string
  user: string
  inside: string
  mac: string
  connections: number
  bytes: number
  first: number
  last: number
  contact?: Contact
}

export type AnswerStatus = 'match' | 'several' | 'address' | 'none' | 'rejected'

export interface Answer {
  request: Request
  status: AnswerStatus
  candidates: Candidate[]
  logins?: Login[]
  destinations?: DestinationUser[]
  notes: string[]
  searched: string[]
}

export interface Search {
  id: string
  kind: 'lookup' | 'view'
  by: string
  case_id?: string
  case?: string
  reason?: string
  created: number
  finished?: number
  status: 'running' | 'done' | 'failed' | 'cancelled'
  error?: string
  title: string
  items: number
  done: number
  found: number
  sha256?: string
  key_id?: string
}

export interface SearchResult {
  search: Search
  answers: Answer[] | null
}

export interface ParsedItem {
  request: Request
  format: string
  raw: string
  case?: string
  title?: string
  notes?: string[]
}

export interface Parsed {
  items: ParsedItem[] | null
  unparsed: { raw: string; error: string }[] | null
}

export interface CaseFields {
  title: string
  agency?: string
  reference?: string
  officer?: string
  contact?: string
  legal_basis?: string
  received?: number
  due?: number
  request?: string
}

export interface CaseEvent {
  at: number
  by: string
  kind: 'created' | 'changed' | 'note' | 'search' | 'download' | 'closed' | 'reopened'
  text?: string
  search?: string
}

export interface Case extends CaseFields {
  id: string
  number: string
  status: 'open' | 'closed'
  owner: string
  assignees: string[] | null
  created: number
  updated: number
  closed?: number
  events: CaseEvent[] | null
  revision: number
}

export interface CaseView {
  case: Case
  searches: Search[] | null
}

export interface Point {
  ts: number
  count: number
}

export interface Feed {
  device_id: string
  device: string
  last_nat: number
  last_login: number
  nat_24h: number
  online: number
}

export interface Gap {
  device: string
  kind: string
  start: number
  end: number
  lost: number
  detail: string
}

export interface Attention {
  level: 'critical' | 'warning' | 'info'
  text: string
  link?: string
}

export interface Overview {
  open_cases: number
  overdue_cases: number
  searches_30d: number
  searches_prior_30d: number
  online: number
  logins_24h: number
  logins_prior_24h: number
  nat_24h: number
  nat_prior_24h: number
  timeline: Point[] | null
  login_timeline: Point[] | null
  feeds: Feed[] | null
  gaps: Gap[] | null
  begins: Record<string, number> | null
  attention: Attention[] | null
  recent_searches: Search[] | null
}

export interface PortUse {
  device: string
  label: string
  proto: string
  ports: number
  of: number
  percent: number
  at: number
}

export interface Pool {
  device: string
  label: string
  kind: 'deterministic' | 'blocks'
  used: number
  of: number
  percent: number
  ports: number
}

export interface Capacity {
  addresses: PortUse[] | null
  subscribers: PortUse[] | null
  pools: Pool[] | null
}

export interface Found {
  user: string
  mac: string
  address: string
  hostname: string
  device: string
  source: string
  online: boolean
  last_seen: number
  logins: number
  contact?: Contact
}

export interface Share {
  label: string
  connections: number
  bytes: number
}

export interface Subscriber {
  user: string
  contact?: Contact
  online: boolean
  current: Login[] | null
  logins: Login[] | null
  from: number
  to: number
  connections: number
  timeline: Point[] | null
  public_use:
    { public: string; ports: number; connections: number; first: number; last: number }[] | null
  destinations: Share[] | null
  countries: Share[] | null
  services: Share[] | null
  notes: string[] | null
}

export interface Connection {
  device: string
  ts: number
  proto: number
  user: string
  inside: string
  inside_port: number
  public: string
  public_port: number
  dst: string
  dst_port: number
  sni: string
  app: string
  country: string
  asn: number
  network: string
  bytes: number
}

export interface Settings {
  organisation?: string
  address?: string
  contact?: string
  logo?: string
  logo_type?: string
  color?: string
  statement?: string
  time_zone?: string
  remind_hours?: number
}

export interface Me {
  name: string
  admin: boolean
  settings: Settings
  time_zone: string
  host: string
  devices: { id: string; name: string }[] | null
  users: string[] | null
  key_id: string
  public_key: string
}

export interface Branding {
  organisation: string
  logo: string
  logo_type: string
  color: string
}

export interface Verdict {
  valid: boolean
  detail: string
  known: boolean
  id?: string
  sha256?: string
  by?: string
  case?: string
  created?: number
  finished?: number
}

export interface ArchiveResult {
  cases: number
  searches: number
  contacts: number
  skipped: number
}
