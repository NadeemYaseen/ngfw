import type { PatchOp } from './appconfig'

/**
 * JSON Patch (RFC 6902) applied in the browser, for documents the UI edits whole: a Central
 * policy package edited with the appliance's policy pages (ADR-0162). The appliance applies
 * patches on its side; this is the same semantics, for the ops the pages send.
 */

export class PatchError extends Error {}

function unescape(seg: string): string {
  return seg.replace(/~1/g, '/').replace(/~0/g, '~')
}

function parse(path: string): string[] {
  if (path === '') return []
  if (!path.startsWith('/')) throw new PatchError(`invalid JSON Pointer ${path}`)
  return path.slice(1).split('/').map(unescape)
}

type Container = Record<string, unknown> | unknown[]

function isContainer(v: unknown): v is Container {
  return typeof v === 'object' && v !== null
}

/** The parent container of path and the last segment. */
function locate(doc: unknown, path: string): [Container, string] {
  const segs = parse(path)
  if (segs.length === 0) throw new PatchError('the document root cannot be the target')
  let cur: unknown = doc
  for (const s of segs.slice(0, -1)) {
    if (Array.isArray(cur)) cur = cur[index(cur, s, false)]
    else if (isContainer(cur) && Object.hasOwn(cur, s)) cur = cur[s]
    else throw new PatchError(`${path}: ${s} does not exist`)
    if (!isContainer(cur)) throw new PatchError(`${path}: ${s} is not an object or array`)
  }
  return [cur as Container, segs[segs.length - 1]]
}

function index(arr: unknown[], seg: string, forAdd: boolean): number {
  if (forAdd && seg === '-') return arr.length
  if (!/^(0|[1-9][0-9]*)$/.test(seg)) throw new PatchError(`${seg} is not an array index`)
  const i = Number(seg)
  if (i > arr.length || (!forAdd && i === arr.length))
    throw new PatchError(`index ${i} is out of range`)
  return i
}

function get(doc: unknown, path: string): unknown {
  if (path === '') return doc
  const [parent, key] = locate(doc, path)
  if (Array.isArray(parent)) return parent[index(parent, key, false)]
  if (!Object.hasOwn(parent, key)) throw new PatchError(`${path} does not exist`)
  return parent[key]
}

function remove(doc: unknown, path: string): unknown {
  const [parent, key] = locate(doc, path)
  if (Array.isArray(parent)) return parent.splice(index(parent, key, false), 1)[0]
  if (!Object.hasOwn(parent, key)) throw new PatchError(`${path} does not exist`)
  const v = parent[key]
  delete parent[key]
  return v
}

function add(doc: unknown, path: string, value: unknown) {
  const [parent, key] = locate(doc, path)
  if (Array.isArray(parent)) parent.splice(index(parent, key, true), 0, value)
  else parent[key] = value
}

function equal(a: unknown, b: unknown): boolean {
  if (a === b) return true
  if (Array.isArray(a) && Array.isArray(b))
    return a.length === b.length && a.every((x, i) => equal(x, b[i]))
  if (isContainer(a) && isContainer(b) && !Array.isArray(a) && !Array.isArray(b)) {
    const ka = Object.keys(a)
    return (
      ka.length === Object.keys(b).length &&
      ka.every((k) => Object.hasOwn(b, k) && equal(a[k], b[k]))
    )
  }
  return false
}

/** Applies ops to a copy of doc; throws PatchError when one does not apply (nothing changes). */
export function applyPatch<T>(doc: T, ops: PatchOp[]): T {
  const out = structuredClone(doc)
  for (const op of ops) {
    switch (op.op) {
      case 'add':
        add(out, op.path, structuredClone(op.value))
        break
      case 'remove':
        remove(out, op.path)
        break
      case 'replace':
        get(out, op.path)
        remove(out, op.path)
        add(out, op.path, structuredClone(op.value))
        break
      case 'move': {
        if (op.path.startsWith(op.from + '/'))
          throw new PatchError(`cannot move ${op.from} into itself`)
        const v = remove(out, op.from)
        add(out, op.path, v)
        break
      }
      case 'copy':
        add(out, op.path, structuredClone(get(out, op.from)))
        break
      case 'test':
        if (!equal(get(out, op.path), op.value))
          throw new PatchError(`${op.path} changed meanwhile; reload and try again`)
        break
    }
  }
  return out
}
