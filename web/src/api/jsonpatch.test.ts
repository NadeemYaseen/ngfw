import { describe, expect, it } from 'vitest'
import { applyPatch, PatchError } from './jsonpatch'

describe('applyPatch (RFC 6902)', () => {
  const doc = { policy: { rules: [{ id: 'a' }, { id: 'b' }], zones: [{ name: 'lan' }] } }

  it('adds, replaces, removes and moves without touching the input', () => {
    const out = applyPatch(doc, [
      { op: 'add', path: '/policy/rules/-', value: { id: 'c' } },
      { op: 'add', path: '/policy/rules/0', value: { id: 'z' } },
      { op: 'replace', path: '/policy/zones/0/name', value: 'inside' },
      { op: 'remove', path: '/policy/rules/2' },
      { op: 'move', from: '/policy/rules/0', path: '/policy/rules/-' },
      { op: 'add', path: '/policy/a~1b', value: 1 },
    ])
    expect(out.policy.rules.map((r) => r.id)).toEqual(['a', 'c', 'z'])
    expect(out.policy.zones[0].name).toBe('inside')
    expect((out.policy as Record<string, unknown>)['a/b']).toBe(1)
    expect(doc.policy.rules).toHaveLength(2)
  })

  it('test guards against concurrent edits; a failing op changes nothing', () => {
    expect(() =>
      applyPatch(doc, [
        { op: 'remove', path: '/policy/rules/0' },
        { op: 'test', path: '/policy/rules/0/id', value: 'a' },
      ]),
    ).toThrow(PatchError)
    expect(
      applyPatch(doc, [{ op: 'test', path: '/policy/rules/1', value: { id: 'b' } }]).policy.rules,
    ).toHaveLength(2)
    expect(() => applyPatch(doc, [{ op: 'remove', path: '/policy/nat' }])).toThrow(/does not exist/)
    expect(() => applyPatch(doc, [{ op: 'replace', path: '/policy/rules/5', value: 1 }])).toThrow(
      /out of range/,
    )
  })
})
