import { describe, expect, it } from 'vitest'
import { cgnatBlock, parseLookup, prefixBits } from './cgnat'

describe('CGNAT block arithmetic (ADR-0140)', () => {
  it('derives the block from the prefixes as det44 does', () => {
    expect(cgnatBlock(24, 28)).toEqual({ ok: true, ratio: 16, ports: 4032 }) // measured on det44
    expect(cgnatBlock(22, 26)).toEqual({ ok: true, ratio: 16, ports: 4032 })
    expect(cgnatBlock(22, 32)).toEqual({ ok: true, ratio: 1024, ports: 63 })
    expect(cgnatBlock(24, 24)).toEqual({ ok: true, ratio: 1, ports: 64512 })
    expect(cgnatBlock(24, 23)).toEqual({ ok: false, reason: 'pool_too_big' })
    expect(cgnatBlock(20, 31)).toEqual({ ok: false, reason: 'ratio_too_high' })
  })
  it('reads single IPv4 prefixes only', () => {
    expect(prefixBits('100.64.0.0/10')).toBe(10)
    expect(prefixBits('fd00::/64')).toBeUndefined()
    expect(prefixBits('10.0.0.0/33')).toBeUndefined()
    expect(prefixBits('300.0.0.0/8')).toBeUndefined()
  })
  it('parses lookups', () => {
    expect(parseLookup(' 100.64.0.7 ')).toEqual({ subscriber: '100.64.0.7' })
    expect(parseLookup('198.51.100.3:41000')).toEqual({ address: '198.51.100.3', port: '41000' })
    expect(parseLookup('198.51.100.3:70000')).toBeUndefined()
    expect(parseLookup('host:80')).toBeUndefined()
  })
})
