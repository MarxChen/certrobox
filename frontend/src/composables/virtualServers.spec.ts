import { describe, expect, it } from 'vitest'

import type { Binding, KnownCertificate, ScopeOption } from '@/api/targets'

import {
  bindingAt,
  certificateHome,
  keptInGlobal,
  knownCertificate,
  readIsOutdated,
  refill,
  serversOf,
  shownScope,
  vdomsOf,
  virtualServerRows,
} from './virtualServers'

const option = (
  scope: ScopeOption['scope'],
  used_by: string[],
  details: Record<string, string> = {},
  unsupported: string | null = null,
): ScopeOption => ({ scope, details, used_by, unsupported })

const builtIn = (vdom: string, used_by: string[], profile = 'p-default') =>
  option({ group: 'LOCAL_CERT_GROUP', member: 1, vdom }, used_by, { profile }, 'built_in')

/** One group made in `global`, used in two VDOMs through a profile each. */
const shared = option(
  { group: 'sites', member: 1, vdom: 'global' },
  ['root: www-vs', 'vd1: www-vs'],
  { certificate: 'www-20270202', profile: 'root: own, vd1: own-2', server_profiles: 'own;own-2' },
)

describe('M5 WP-4j FortiADC by virtual server', () => {
  it('has one row per virtual server, with its own profile and VDOM and never `global`', () => {
    const rows = virtualServerRows([
      builtIn('root', []),
      builtIn('vd1', ['vd1: old-vs']),
      option({ group: 'idle', member: 1, vdom: 'global' }, []),
      shared,
    ])
    expect(rows.map((r) => [r.name, r.profile, r.vdom, r.group])).toEqual([
      ['www-vs', 'own', 'root', 'sites'],
      ['old-vs', 'p-default', 'vd1', 'LOCAL_CERT_GROUP'],
      ['www-vs', 'own-2', 'vd1', 'sites'],
    ])
  })

  it('says where each listens and whether it requires SNI (M5 WP-4l)', () => {
    const details = { addresses: '10.16.0.64:443;172.16.0.164:80-90 443', client_sni: 'enable;' }
    const rows = virtualServerRows([{ ...shared, details: { ...shared.details, ...details } }])
    expect(rows.map((r) => [r.address, r.clientSni])).toEqual([
      ['10.16.0.64:443', true],
      ['172.16.0.164:80-90 443', null],
    ])
    // A read from before, or a list that was cut.
    const cut = { ...shared, details: { addresses: '10.16.0.64:443;...', client_sni: 'disable;...' } }
    expect(virtualServerRows([cut]).map((r) => [r.address, r.clientSni])).toEqual([
      ['10.16.0.64:443', false],
      [null, null],
    ])
    expect(virtualServerRows([shared]).map((r) => [r.address, r.clientSni])).toEqual([
      [null, null],
      [null, null],
    ])
  })

  it('has a row for each certificate of a group with several (SNI)', () => {
    const second = { ...shared, scope: { ...shared.scope, member: 2 } }
    const rows = virtualServerRows([shared, second])
    expect(rows.map((r) => [r.vdom, r.option.scope.member])).toEqual([
      ['root', 1],
      ['root', 2],
      ['vd1', 1],
      ['vd1', 2],
    ])
  })

  it('shows a group a push can create as the one in use now', () => {
    const create = option({ group: 'crx-own_certgrp', member: 1, vdom: 'root' }, ['own-vs'], {
      profile: 'own',
      replaced_group: 'LOCAL_CERT_GROUP',
    })
    const both = virtualServerRows([create, builtIn('root', ['own-vs'], 'own')])
    expect(both.map((r) => [r.name, r.group, r.create, r.needsCreate])).toEqual([
      ['own-vs', 'LOCAL_CERT_GROUP', create, true],
    ])
    // The list was cut before the built-in group.
    expect(virtualServerRows([create])).toMatchObject([
      { name: 'own-vs', group: 'LOCAL_CERT_GROUP', create, needsCreate: true },
    ])
    expect(virtualServerRows([builtIn('root', ['vs'])])[0]).toMatchObject({
      create: null,
      needsCreate: false,
    })
    // Too many virtual servers use the profile: a push cannot create it (M5 WP-4u).
    const refused = { ...create, unsupported: 'too_many_servers' }
    const rows = virtualServerRows([refused, builtIn('root', ['own-vs'], 'own')])
    expect(rows[0]?.needsCreate).toBe(false)
  })

  it('has no other rows for the group a push can create instead of a shared one (WP-4p)', () => {
    const second = { ...shared, scope: { ...shared.scope, member: 2 } }
    const [one, two] = [1, 2].map((member) =>
      option({ group: 'crx-own-2-vd1_certgrp', member, vdom: 'vd1' }, ['vd1: www-vs'], {
        replaced_group: 'sites',
      }),
    ) as [ScopeOption, ScopeOption]
    const rows = virtualServerRows([shared, second, one, two])
    expect(rows.map((r) => [r.vdom, r.option, r.create])).toEqual([
      ['root', shared, null],
      ['root', second, null],
      ['vd1', shared, one],
      ['vd1', second, two],
    ])
    expect(rows.some((r) => r.needsCreate)).toBe(false)
  })

  it('knows where a certificate can be kept (M5 WP-4p)', () => {
    const places = ['vdom', 'global'] as [string, string]
    const own = { group: 'g', member: 1, vdom: 'root' }
    expect(certificateHome(own, [shared], places)).toEqual({ vdom: 'root' })
    expect(certificateHome({ ...own, vdom: 'vd1' }, [], places)).toEqual({ vdom: 'vd1' })
    expect(certificateHome(shared.scope, [shared], places)).toEqual({ vdom: null })
    // No virtual domains, nothing picked yet, or a service without the choice.
    expect(certificateHome(own, [option(own, ['www-vs'])], places)).toBeNull()
    expect(certificateHome({ ...own, vdom: '' }, [shared], places)).toBeNull()
    expect(certificateHome(null, [shared], places)).toBeNull()
    expect(certificateHome(own, [shared], undefined)).toBeNull()

    const binding = { service: 'cert_group', scope: own }
    expect(keptInGlobal(binding)).toBe(false)
    expect(keptInGlobal({ ...binding, shared_store: true })).toBe(true)
    expect(keptInGlobal({ ...binding, scope: shared.scope })).toBe(true)
    expect(keptInGlobal({ service: 'sslvpn', scope: { vdom: 'global' } })).toBe(false)
  })

  it('asks for another read when an older one refused global groups', () => {
    const refused = { ...shared, unsupported: 'global_group' }
    expect(readIsOutdated([refused])).toBe(true)
    expect(virtualServerRows([refused])).toEqual([])
    expect(readIsOutdated([shared])).toBe(false)
  })

  it('names the virtual servers and VDOMs of a binding from the last read', () => {
    const usage = { used_by: shared.used_by, read_at: '2026-12-26T10:00:00Z' }
    const placed = { service: 'cert_group', scope: shared.scope, usage }
    const root = { id: 'root: www-vs', name: 'www-vs', vdom: 'root' }
    const vd1 = { id: 'vd1: www-vs', name: 'www-vs', vdom: 'vd1' }
    expect(serversOf(placed)).toEqual([
      { ...root, address: null, profile: null, clientSni: null },
      { ...vd1, address: null, profile: null, clientSni: null },
    ])
    // M5 WP-4l, WP-4m: where each listens, its SSL profile and whether that requires SNI.
    const full = {
      ...usage,
      addresses: ['10.16.0.64:443', null],
      client_sni: [false, true],
      profiles: ['own', null],
    }
    expect(serversOf({ ...placed, usage: full })).toEqual([
      { ...root, address: '10.16.0.64:443', profile: 'own', clientSni: false },
      { ...vd1, address: null, profile: null, clientSni: true },
    ])
    expect(vdomsOf(placed)).toEqual(['root', 'vd1'])
    // Not read: a global group says nothing about the servers, a VDOM's own does.
    expect(vdomsOf({ ...placed, usage: null })).toEqual([])
    expect(vdomsOf({ ...placed, usage: null, scope: { ...shared.scope, vdom: 'vd1' } })).toEqual([
      'vd1',
    ])
    expect(serversOf({ service: 'sni', scope: {}, usage })).toEqual([])
  })

  it('leaves `global` and the usual member number out of what is shown', () => {
    expect(shownScope(shared.scope)).toEqual({ group: 'sites' })
    expect(shownScope({ group: 'sites', member: 2, vdom: 'vd1' })).toEqual({
      group: 'sites',
      member: 2,
      vdom: 'vd1',
    })
    expect(shownScope(null)).toEqual({})
  })

  it('knows the certificate a place uses by the name on the device', () => {
    const known: KnownCertificate = {
      object_name: 'www-20270202',
      certificate_id: 'c1',
      certificate_name: 'www.example.com',
      version_no: 3,
    }
    expect(knownCertificate(shared, [known])).toBe(known)
    expect(knownCertificate(shared, [])).toBeNull()
    expect(knownCertificate(shared, undefined)).toBeNull()
    expect(knownCertificate(builtIn('root', []), [known])).toBeNull()
    expect(knownCertificate(null, [known])).toBeNull()
  })

  it('finds the one binding of a group from each of its virtual servers', () => {
    const binding = {
      id: 'b1',
      service: 'cert_group',
      scope: { vdom: 'global', member: 1, group: 'sites' },
    } as unknown as Binding
    const [first, second] = virtualServerRows([shared])
    expect(bindingAt(first?.option, [binding])).toBe(binding)
    expect(bindingAt(second?.option, [binding])).toBe(binding)
    expect(bindingAt({ ...shared, scope: { ...shared.scope, member: 2 } }, [binding])).toBeNull()
    expect(bindingAt(null, [binding])).toBeNull()
  })

  it('fills a field in without losing what the person chose', () => {
    expect(refill(null, null, 'a', false)).toBe('a')
    expect(refill('a', 'a', 'b', false)).toBe('b')
    expect(refill('a', 'a', null, false)).toBeNull()
    expect(refill('own', 'a', 'b', false)).toBe('own')
    // Entering an existing binding shows its values.
    expect(refill('own', 'a', 'b', true)).toBe('b')
  })
})
