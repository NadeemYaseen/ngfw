import { describe, expect, it } from 'vitest'
import { contactsFromCSV, parseCSV } from './csv'

describe('customer CSV', () => {
  it('reads quotes, line ends and other separators', () => {
    expect(parseCSV('a;b\r\n"x ""y"";1";2\r\n\r\n')).toEqual([
      ['a', 'b'],
      ['x "y";1', '2'],
    ])
  })
  it('maps the columns by their header', () => {
    expect(
      contactsFromCSV(
        '\uFEFFUsername,Full Name,Mobile,Other\nalice,"Smith, A",555-0100,x\n,none,,\n',
        'no',
      ),
    ).toEqual({ alice: { name: 'Smith, A', phone: '555-0100' } })
    expect(() => contactsFromCSV('a,b\n1,2', 'no user column')).toThrow('no user column')
  })
})
