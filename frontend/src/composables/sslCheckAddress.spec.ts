import { describe, expect, it } from 'vitest'

import type { ScopeOption } from '@/api/targets'

import { addressOfServer, otherAddress, refilled, serverAddress } from './sslCheckAddress'

function option(addresses?: string, usedBy: string[] = ['vs-a', 'vs-b']): ScopeOption {
  return {
    scope: { group: 'g', member: 1, vdom: 'root' },
    details: addresses === undefined ? {} : { addresses },
    used_by: usedBy,
    unsupported: null,
  }
}

describe('serverAddress', () => {
  it('takes the picked server and its first port', () => {
    const both = option('172.16.0.63:443;172.16.0.64:80-90 100')
    expect(serverAddress(both, 'vs-a')).toBe('172.16.0.63:443')
    expect(serverAddress(both, 'vs-b')).toBe('172.16.0.64:80')
    expect(serverAddress(option('[2001:db8::1]:443'), 'vs-a')).toBe('[2001:db8::1]:443')
  })

  it('is null when the device did not tell', () => {
    expect(serverAddress(option(';172.16.0.64:443'), 'vs-a')).toBeNull()
    expect(serverAddress(option('172.16.0.63:443;...'), 'vs-b')).toBeNull()
    expect(serverAddress(option(), 'vs-a')).toBeNull()
    expect(serverAddress(option('172.16.0.63:443'), 'gone')).toBeNull()
    expect(serverAddress(null, null)).toBeNull()
  })
})

describe('addressOfServer', () => {
  it('needs no picked certificate, and none that can be replaced (M5 WP-4i)', () => {
    const blocked = { ...option('172.16.0.65:443', ['vs-c']), unsupported: 'built_in' }
    const list = [option('172.16.0.63:443;172.16.0.64:80'), blocked]
    expect(addressOfServer(list, 'vs-b')).toBe('172.16.0.64:80')
    expect(addressOfServer(list, 'vs-c')).toBe('172.16.0.65:443')
    expect(addressOfServer(list, 'vs-d')).toBeNull()
    expect(addressOfServer(list, null)).toBeNull()
  })
})

describe('otherAddress', () => {
  const known = option('172.16.0.63:443 8000-8010;[2001:db8::1]:443')
  const all = ['172.16.0.63:443 8000-8010', '[2001:db8::1]:443']

  it('accepts every address and port of the place', () => {
    for (const text of [
      '172.16.0.63:443',
      '172.16.0.63',
      'www.example.com@172.16.0.63',
      ' www.example.com@172.16.0.63:8005 ',
      'https://172.16.0.63/path',
      'www.example.com@[2001:DB8:0::1]:443',
      '2001:db8::1',
    ]) {
      expect(otherAddress(known, text), text).toBeNull()
    }
  })

  it('names the right ones for another address or port', () => {
    for (const text of ['172.16.0.64:443', '172.16.0.63:8443', 'www.example.com@[2001:db8::2]']) {
      expect(otherAddress(known, text), text).toEqual(all)
    }
  })

  it('says nothing when it cannot tell', () => {
    expect(otherAddress(known, '')).toBeNull()
    expect(otherAddress(known, 'www.example.com:443')).toBeNull()
    expect(otherAddress(known, '999.1.1.1:443')).toBeNull()
    expect(otherAddress(option(), '172.16.0.64:443')).toBeNull()
    expect(otherAddress(option('172.16.0.63:443;'), '172.16.0.64:443')).toBeNull()
    expect(otherAddress(option('172.16.0.63:443;...'), '172.16.0.64:443')).toBeNull()
    expect(otherAddress(null, '172.16.0.64:443')).toBeNull()
  })
})

describe('refilled', () => {
  it('fills an empty field and replaces only what it filled itself', () => {
    expect(refilled('', null, '172.16.0.63:443')).toBe('172.16.0.63:443')
    expect(refilled('172.16.0.63:443', '172.16.0.63:443', '172.16.0.64:443')).toBe('172.16.0.64:443')
    expect(refilled('172.16.0.63:443', '172.16.0.63:443', null)).toBe('')
    expect(refilled('www.example.com@172.16.0.63:443', '172.16.0.63:443', '172.16.0.64:443')).toBe(
      'www.example.com@172.16.0.63:443',
    )
  })
})
