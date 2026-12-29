import { describe, expect, it } from 'vitest'

import type { CertVersion } from '@/api/certificates'
import type { Binding, BindingScope, ScopeOption } from '@/api/targets'

import {
  addedAt,
  asksForDomain,
  certificateDomains,
  firstDomain,
  groupMembers,
  isAdded,
  memberToAdd,
} from './addedMember'
import { placeSteps } from './targets'

const option = (
  scope: BindingScope,
  details: Record<string, string> = {},
  unsupported: string | null = null,
): ScopeOption => ({
  scope,
  details: { profile: 'p1', addresses: '10.16.0.64:443', ...details },
  used_by: ['www-vs'],
  unsupported,
})
const at = (member: number, group = 'sites') => ({ group, member, vdom: 'root' })
const bound = (scope: BindingScope) => ({ service: 'cert_group', scope }) as unknown as Binding
const version = (subject_dn: string, ...names: string[]) =>
  ({
    subject_dn,
    san: names.map((value) => ({ type: value.startsWith('10.') ? 'ip' : 'dns', value })),
  }) as unknown as CertVersion

describe('a certificate added to a group for another domain (M5 WP-4k)', () => {
  const first = option(at(1), { certificate: 'www', default: 'enable', public_key: 'k' })

  it('takes the lowest number neither the device nor a binding uses', () => {
    const options = [first, option(at(3), { certificate: 'mail' }), option(at(2, 'other'))]
    expect(memberToAdd(options, 'www-vs', [])?.scope).toEqual(at(2))
    expect(memberToAdd(options, 'www-vs', [bound(at(2))])?.scope).toEqual(at(4))
    expect(memberToAdd(options, 'www-vs', [bound(at(2, 'other'))])?.scope).toEqual(at(2))
    expect(memberToAdd([option(at(2))], 'www-vs', [])?.scope).toEqual(at(1))
  })

  it('has none for a server without a group that can be changed', () => {
    expect(memberToAdd([first], null, [])).toBeNull()
    expect(memberToAdd([first], 'api-vs', [])).toBeNull()
    expect(memberToAdd([option(at(1), {}, 'built_in')], 'www-vs', [])).toBeNull()
    // A group that is still to be created.
    const create = option(at(1), { replaced_group: 'LOCAL_CERT_GROUP' })
    expect(memberToAdd([create], 'www-vs', [])).toBeNull()
    // It replaces a built-in group: only the certificate of the push goes there.
    const builtIn = option(at(1, 'LOCAL_CERT_GROUP'), {}, 'built_in')
    expect(memberToAdd([builtIn, create], 'www-vs', [], true)).toBeNull()
  })

  it('can be of the group the push creates for the server (M5 WP-4p)', () => {
    const create = (member: number) =>
      option(at(member, 'crx-p1_certgrp'), { replaced_group: 'sites' })
    const added = memberToAdd([first, create(1), create(2)], 'www-vs', [], true)
    expect(added?.scope).toEqual(at(3, 'crx-p1_certgrp'))
    expect(placeSteps('www-vs', added as ScopeOption).slice(2)).toEqual([
      { kind: 'group', name: 'crx-p1_certgrp', note: 'create' },
      { kind: 'member', name: '3', note: 'add' },
    ])
  })

  it('is used where the group is, without the certificate of the member beside it', () => {
    const added = addedAt([first], at(2))
    expect(added).toEqual({
      scope: at(2),
      details: { profile: 'p1', addresses: '10.16.0.64:443', added: 'enable' },
      used_by: ['www-vs'],
      unsupported: null,
    })
    expect(added && isAdded(added)).toBe(true)
    expect(isAdded(first)).toBe(false)
    expect(addedAt([first], at(2, 'gone'))).toBeNull()
    expect(groupMembers([first, option(at(1, 'other'))], at(9))).toEqual([first])
    expect(placeSteps('www-vs', added as ScopeOption).slice(2)).toEqual([
      { kind: 'group', name: 'sites', note: null },
      { kind: 'member', name: '2', note: 'add' },
    ])
  })

  it('knows the domains of a certificate, SAN and CN', () => {
    const www = version('CN=www.example.com,O=Example', '*.example.com', 'example.com', '10.0.0.1')
    expect(certificateDomains(www)).toEqual(['*.example.com', 'example.com', 'www.example.com'])
    expect(certificateDomains(version('O=No CN', 'a.example'))).toEqual(['a.example'])
    expect(certificateDomains(null)).toEqual([])
    // Filled in: one a client can ask for; the person enters it for a wildcard.
    expect(firstDomain(certificateDomains(www))).toBe('example.com')
    expect(firstDomain(['*.example.com'])).toBeNull()
    expect(firstDomain(['Test CA', '10.0.0.1'])).toBeNull()
  })

  it('tells whether an address asks for one of them', () => {
    const domains = ['shop.example.org', '*.example.com']
    for (const right of [
      'shop.example.org@10.16.0.64:443',
      'SHOP.example.org@10.16.0.64',
      'www.example.com@[2001:db8::1]:443',
      'shop.example.org:443',
      'https://shop.example.org/',
      ' ',
    ]) {
      expect(asksForDomain(right, domains), right).toBe(true)
    }
    for (const wrong of [
      '10.16.0.64:443',
      '[2001:db8::1]:443',
      'example.com@10.16.0.64:443',
      'a.www.example.com@10.16.0.64:443',
      'www.example.org@10.16.0.64:443',
    ]) {
      expect(asksForDomain(wrong, domains), wrong).toBe(false)
    }
  })
})
