/** M5 WP-4m (S-2): an SSL Check address per virtual server in the binding form. */

import { describe, expect, it } from 'vitest'

import type { Binding, ScopeOption } from '@/api/targets'

import {
  addressLeftOut,
  confirmsChanged,
  listeningAlone,
  listeningAt,
  listeningOf,
  otherAddress,
  refusesWithoutDomain,
  serverAddresses,
  serverConfirms,
} from './serverAddresses'

const A = 'root: www-vs'
const B = 'vd1: www-vs'
const option = (addresses: string, used_by = [A, B]): ScopeOption => ({
  scope: { group: 'sites', member: 1, vdom: 'global' },
  details: { addresses },
  used_by,
  unsupported: null,
})
const place = listeningAt(option('10.16.0.64:443;172.16.0.164:443 8443'))
const binding = (more: Partial<Binding>): Binding => ({ confirm: null, ...more }) as Binding
const checks = (a: string | null, b: string | null) =>
  [
    { server: A, confirm: a },
    { server: B, confirm: b },
  ] as unknown as Binding['checks']
const texts = (list: { text: string }[]) => list.map((a) => a.text)

describe('where the virtual servers of a place listen', () => {
  it('comes from the read, or from the binding when the read does not have the place', () => {
    expect([...place]).toEqual([
      [A, '10.16.0.64:443'],
      [B, '172.16.0.164:443 8443'],
    ])
    const usage = { used_by: [A, B], read_at: '', addresses: ['10.16.0.64:443', null] }
    expect([...listeningOf(binding({ usage }))]).toEqual([
      [A, '10.16.0.64:443'],
      [B, null],
    ])
    expect([...listeningOf(binding({ checks: checks('a:443', null) })).keys()]).toEqual([A, B])
  })

  it('is known for one alone before its certificate is picked', () => {
    const list = [option('', [B]), option('10.16.0.64:443;...'), option('172.16.0.165:443', [B])]
    expect([...listeningAlone(list, B)]).toEqual([[B, '172.16.0.165:443']])
    expect([...listeningAlone(list, 'vd1: gone')]).toEqual([['vd1: gone', null]])
  })
})

describe('refusesWithoutDomain (M5 WP-4r)', () => {
  it('is known for each virtual server, from the read or from the binding', () => {
    const read = option('')
    read.details = { client_sni: 'disable;enable' }
    expect([A, B].map((s) => refusesWithoutDomain(s, [read]))).toEqual([false, true])
    expect(refusesWithoutDomain(B, [option('')])).toBe(false)
    const usage = { used_by: [A, B], read_at: '', client_sni: [null, true] }
    const bound = binding({ usage })
    expect([A, B].map((s) => refusesWithoutDomain(s, [], bound))).toEqual([false, true])
    expect(refusesWithoutDomain('vd1: gone', [read], bound)).toBe(false)
  })
})

describe('serverAddresses', () => {
  it('fills in each with its own IP and port', () => {
    const list = serverAddresses(place, null, [])
    expect(texts(list)).toEqual(['10.16.0.64:443', '172.16.0.164:443'])
    expect(serverConfirms(list)).toEqual([
      { server: A, confirm: '10.16.0.64:443' },
      { server: B, confirm: '172.16.0.164:443' },
    ])
  })

  it('writes the domain only for a server that needs one', () => {
    const list = serverAddresses(place, null, [], (server) =>
      server === B ? 'www.example.com' : null,
    )
    expect(texts(list)).toEqual(['10.16.0.64:443', 'www.example.com@172.16.0.164:443'])
    // The certificate is picked later: only an address filled in by the form follows.
    const typed = serverAddresses(place, null, []).map((a) =>
      a.server === A ? { ...a, text: '10.16.0.99:443' } : a,
    )
    expect(texts(serverAddresses(place, null, typed, () => 'www.example.com'))).toEqual([
      '10.16.0.99:443',
      'www.example.com@172.16.0.164:443',
    ])
  })

  it('shows what is stored, also "not checked", and fills in one that is new', () => {
    const stored = binding({ checks: checks('www.example.com@10.16.0.64:443', null) })
    expect(texts(serverAddresses(place, stored, []))).toEqual(['www.example.com@10.16.0.64:443', ''])
    const one = binding({ checks: checks('a.example@10.16.0.64', null)?.slice(0, 1) })
    expect(texts(serverAddresses(place, one, []))).toEqual([
      'a.example@10.16.0.64',
      '172.16.0.164:443',
    ])
  })

  it('gives the one address from before to the server that listens there', () => {
    const before = binding({ confirm: 'www.example.com@172.16.0.164:8443' })
    const list = serverAddresses(place, before, [])
    expect(texts(list)).toEqual(['10.16.0.64:443', 'www.example.com@172.16.0.164:8443'])
    expect(addressLeftOut(before, list)).toBeNull()
    // A name alone does not tell which of two, but it does for the only one.
    const named = binding({ confirm: 'www.example.com' })
    const none = serverAddresses(place, named, [])
    expect(texts(none)).toEqual(['10.16.0.64:443', '172.16.0.164:443'])
    expect(addressLeftOut(named, none)).toBe('www.example.com')
    const only = listeningAt(option('10.16.0.64:443', [A]))
    expect(texts(serverAddresses(only, named, []))).toEqual(['www.example.com'])
    expect(addressLeftOut(null, list)).toBeNull()
    expect(addressLeftOut(before, [])).toBeNull()
  })

  it('keeps what was typed or emptied after another read', () => {
    const list = serverAddresses(place, null, [])
    const [a, b] = list
    if (!a || !b) throw new Error('two servers')
    const typed = [{ ...a, text: 'www.example.com@10.16.0.64:443' }, { ...b, text: '' }]
    expect(texts(serverAddresses(place, null, typed))).toEqual(texts(typed))
    // It listens elsewhere now: only an address of the person's own stays.
    const moved = listeningAt(option('10.16.0.70:443;172.16.0.170:443'))
    expect(texts(serverAddresses(moved, null, typed))).toEqual([
      'www.example.com@10.16.0.64:443',
      '172.16.0.170:443',
    ])
  })
})

describe('otherAddress', () => {
  it("warns of another server's address, not of what it cannot tell", () => {
    const at = (text: string, listens: string | null = '10.16.0.64:443') =>
      otherAddress({ text, listens })
    expect(at('www.example.com@10.16.0.64:443')).toBeNull()
    expect(at('172.16.0.164:443')).toBe('10.16.0.64:443')
    expect(at('')).toBeNull()
    expect(at('www.example.com')).toBeNull()
    expect(at('172.16.0.164:443', null)).toBeNull()
  })
})

describe('confirmsChanged', () => {
  const same = [
    { server: A, confirm: 'a.example:443' },
    { server: B, confirm: null },
  ]
  it('is true only for something to save', () => {
    const stored = binding({ checks: checks('a.example:443', null) })
    expect(confirmsChanged(stored, same)).toBe(false)
    expect(confirmsChanged(stored, same.slice(0, 1))).toBe(true)
    expect(confirmsChanged(stored, [{ server: A, confirm: null }, ...same.slice(1)])).toBe(true)
    expect(confirmsChanged(binding({}), same)).toBe(true)
    expect(confirmsChanged(binding({ confirm: 'a.example:443' }), same)).toBe(true)
  })
})
