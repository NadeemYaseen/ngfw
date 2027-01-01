import { describe, expect, it } from 'vitest'
import { fromInput, showTime, toInput } from './time'

describe('portal times', () => {
  it('reads and writes times in the portal zone, not the browser’s', () => {
    const ms = Date.UTC(2027, 0, 1, 9, 5, 9)
    expect(toInput(ms, 'Asia/Karachi')).toBe('2027-01-01T14:05:09')
    expect(fromInput('2027-01-01T14:05:09', 'Asia/Karachi')).toBe(ms)
    expect(fromInput('2027-01-01T14:05', 'Asia/Karachi')).toBe(ms - 9000)
    expect(showTime(ms, 'UTC')).toBe('2027-01-01 09:05:09')
    expect(showTime(0, 'UTC')).toBe('—')
    expect(fromInput('', 'UTC')).toBeUndefined()
  })
  it('survives clock changes and midnight', () => {
    for (const v of ['2026-03-29T03:30:00', '2026-10-25T01:59:59', '2026-10-25T00:00:00'])
      expect(toInput(fromInput(v, 'Europe/Berlin')!, 'Europe/Berlin')).toBe(v)
  })
})
