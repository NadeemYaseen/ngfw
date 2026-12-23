import { describe, expect, it } from 'vitest'
import { vrfUsers } from './vrfutil'

describe('vrfUsers', () => {
  it('lists the interfaces of every kind and the routes in a VRF', () => {
    const net = {
      vrfs: [{ name: 'guest', table_id: 10 }],
      interfaces: [{ name: 'eth2', vrf: 'guest' }, { name: 'eth3' }],
      vlans: [{ name: 'eth3.20', parent: 'eth3', id: 20, vrf: 'guest' }],
      static_routes: [
        { prefix: '0.0.0.0/0', next_hop: '192.0.2.1', vrf: 'guest' },
        { prefix: '10.0.0.0/8', next_hop: '10.1.1.1' },
      ],
    }
    expect(vrfUsers(net, 'guest')).toEqual(['eth2', 'eth3.20', '0.0.0.0/0'])
    expect(vrfUsers(net, 'other')).toEqual([])
  })
})
