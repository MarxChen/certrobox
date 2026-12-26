/** M5 WP-4m: the rows of the binding lists. */

import { describe, expect, it } from 'vitest'

import type { Binding, ServerCheck } from '@/api/targets'

import { bindingRows } from './bindingRows'

const READ_AT = '2026-12-26T12:00:00Z'
const check = (server: string, more: Partial<ServerCheck>): ServerCheck => ({
  server,
  confirm: `${server}.example:443`,
  check_state: 'match',
  check_result: 'ok',
  checked_at: READ_AT,
  observed_fingerprint: 'aa',
  observed_at: READ_AT,
  ...more,
})
const binding = (id: string, more: Partial<Binding> = {}): Binding =>
  ({
    id,
    target_id: 't1',
    service: 'cert_group',
    scope: { group: 'sites', member: 1, vdom: 'global' },
    confirm: null,
    check_address: null,
    check_state: 'mismatch',
    check_result: null,
    checked_at: null,
    observed_fingerprint: 'bb',
    observed_at: null,
    ...more,
  }) as Binding
const usage = (used_by: string[], more = {}) => ({ used_by, read_at: READ_AT, ...more })
const plain = (id: string, target_id = 't1') =>
  binding(id, { target_id, service: 'management', scope: {}, usage: null })

describe('bindingRows', () => {
  it('has a row per virtual server with its own check', () => {
    const shared = binding('b1', {
      usage: usage(['vd1: www-vs', 'root: www-vs'], {
        addresses: ['172.16.0.164:443', '10.16.0.64:443'],
        client_sni: [true, false],
        profiles: ['p2', 'p1'],
      }),
      checks: [
        check('root: www-vs', {}),
        check('vd1: www-vs', { check_state: 'mismatch', observed_fingerprint: 'cc' }),
      ],
    })
    const rows = bindingRows([shared])
    expect(rows.map((r) => [r.server?.vdom, r.server?.address, r.server?.profile])).toEqual([
      ['root', '10.16.0.64:443', 'p1'],
      ['vd1', '172.16.0.164:443', 'p2'],
    ])
    expect(
      rows.map(({ check: c }) => [c.server, c.check_state, c.observed_fingerprint]),
    ).toEqual([
      ['root: www-vs', 'match', 'aa'],
      ['vd1: www-vs', 'mismatch', 'cc'],
    ])
    expect(new Set(rows.map((r) => r.key)).size).toBe(2)
    expect(rows.every((r) => r.binding === shared)).toBe(true)
  })

  it('keeps the certificates of one virtual server (SNI) together, after the other services', () => {
    const servers = usage(['root: b-vs', 'root: a-vs'])
    const second = binding('b2', { scope: { group: 'sites', member: 2 }, usage: servers })
    const rows = bindingRows([binding('b1', { usage: servers }), second, plain('m')])
    expect(rows.map((r) => [r.server?.name, r.binding.id])).toEqual([
      [undefined, 'm'],
      ['a-vs', 'b1'],
      ['a-vs', 'b2'],
      ['b-vs', 'b1'],
      ['b-vs', 'b2'],
    ])
  })

  it('keeps the targets of a certificate in their order', () => {
    const first = binding('b1', { usage: usage(['z-vs']) })
    const other = binding('b2', { target_id: 't2', usage: usage(['a-vs']) })
    expect(bindingRows([first, plain('m2', 't2'), other]).map((r) => r.key)).toEqual([
      'b1 z-vs',
      'm2',
      'b2 a-vs',
    ])
  })

  it('is not set for a virtual server without an address', () => {
    const rows = bindingRows([
      binding('b1', { usage: usage(['a-vs', 'b-vs']), checks: [check('a-vs', {})] }),
    ])
    expect(rows.map((r) => r.check.check_state)).toEqual(['match', 'not_set'])
  })

  it('shows one address of the whole binding on every row, checked as such', () => {
    const rows = bindingRows([
      binding('b1', { confirm: 'www.example.com', usage: usage(['a-vs', 'b-vs']) }),
    ])
    expect(rows.map((r) => [r.check.server, r.check.confirm, r.check.check_state])).toEqual([
      [null, 'www.example.com', 'mismatch'],
      [null, 'www.example.com', 'mismatch'],
    ])
  })

  it('has one row when no virtual server is known, and those with an address before a read', () => {
    expect(bindingRows([binding('b1', { usage: usage([]) })])).toMatchObject([
      { key: 'b1', server: null, check: { server: null } },
    ])
    expect(bindingRows([binding('b1', { usage: null })])).toHaveLength(1)
    const unread = binding('b1', { usage: null, checks: [check('vd1: www-vs', {})] })
    expect(bindingRows([unread])).toMatchObject([
      { server: { name: 'www-vs', vdom: 'vd1', address: null }, check: { check_state: 'match' } },
    ])
  })
})
