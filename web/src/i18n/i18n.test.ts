import { describe, expect, it } from 'vitest'
import { countryName, formatBits, formatBytes, t } from './index'

describe('i18n', () => {
  it('translates keys and interpolates params', () => {
    expect(t('app.name')).toBe('Gencore NGFW')
    expect(t('table.sortBy', { column: 'Time' })).toBe('Sort by Time')
  })
  it('leaves unknown params visible rather than dropping them', () => {
    expect(t('table.sortBy')).toBe('Sort by {column}')
  })
  it('formats bit rates and byte counts with sensible units', () => {
    expect(formatBits(950)).toBe('950 bps')
    expect(formatBits(2_500_000)).toBe('2.5 Mbps')
    expect(formatBits(10_400_000_000)).toBe('10.4 Gbps')
    expect(formatBytes(1024)).toBe('1 KB')
    expect(formatBytes(3.5 * 1024 ** 3)).toBe('3.5 GB')
  })
})

describe('countryName', () => {
  it('names a country by its ISO code, and keeps an unknown code', () => {
    expect(countryName('US')).toBe('United States (US)')
    expect(countryName('GB')).toBe('United Kingdom (GB)')
    expect(countryName('X1')).toBe('X1')
  })
})
