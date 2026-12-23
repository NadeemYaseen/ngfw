import { describe, expect, it } from 'vitest'
import { prefixesToText, textToPrefixes } from './routingutil'

describe('BGP prefix lists', () => {
  it('parses exact and le entries and writes them back', () => {
    const text = '10.0.0.0/8 le 24\n\n 192.0.2.0/24 \n2001:db8::/32 le 48\n198.51.100.0/24 le 24'
    const { list, error } = textToPrefixes(text)
    expect(error).toBeUndefined()
    expect(list).toEqual([
      { prefix: '10.0.0.0/8', max_length: 24 },
      { prefix: '192.0.2.0/24' },
      { prefix: '2001:db8::/32', max_length: 48 },
      { prefix: '198.51.100.0/24' },
    ])
    expect(prefixesToText(list)).toBe(
      '10.0.0.0/8 le 24\n192.0.2.0/24\n2001:db8::/32 le 48\n198.51.100.0/24',
    )
  })

  it('reports the first bad line', () => {
    expect(textToPrefixes('10.0.0.0').error).toEqual({ line: '10.0.0.0', reason: 'format' })
    expect(textToPrefixes('10.0.0.0/8 ge 9').error?.reason).toBe('format')
    expect(textToPrefixes('10.0.0.0/33').error?.reason).toBe('length')
    expect(textToPrefixes('10.0.0.0/16 le 8').error?.reason).toBe('length')
    expect(textToPrefixes('2001:db8::/32 le 129').error?.reason).toBe('length')
  })
})
