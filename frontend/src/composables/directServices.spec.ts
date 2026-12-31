import { describe, expect, it } from 'vitest'

import type { Certificate } from '@/api/certificates'
import type { ScopeOption } from '@/api/targets'

import {
  DNS_TLS,
  SERVER_SSL,
  certificateNotes,
  certificateProblems,
  directPlace,
  dnsCheckAddress,
  dnsPorts,
  isDirect,
  isUnseen,
  optionPlace,
  profileSteps,
} from './directServices'

const option = (
  scope: ScopeOption['scope'],
  details: Record<string, string> = {},
  used_by: string[] = [],
): ScopeOption => ({ scope, details, used_by, unsupported: null })
const read = (used_by: string[]) => ({ used_by, read_at: '2026-12-31T01:00:00Z' })

describe('M5 WP-4n FortiADC settings that name a certificate themselves', () => {
  it('are the two services, of which clients see only DNS', () => {
    expect([SERVER_SSL, DNS_TLS, 'cert_group', null].map(isDirect)).toEqual([
      true,
      true,
      false,
      false,
    ])
    expect(isUnseen({ unseen: [SERVER_SSL] }, SERVER_SSL)).toBe(true)
    expect(isUnseen({ unseen: [SERVER_SSL] }, DNS_TLS)).toBe(false)
    expect(isUnseen({}, SERVER_SSL)).toBe(false)
  })

  it('names `root` only on a unit with VDOMs', () => {
    const service = SERVER_SSL
    const scope = { profile: 'backend', vdom: 'root' }
    expect(directPlace({ service, scope })).toBe('backend')
    expect(directPlace({ service, scope, usage: read(['www-vs']) })).toBe('backend')
    expect(directPlace({ service, scope, usage: read(['root: www-vs']) })).toBe('backend (root)')
    expect(directPlace({ service, scope: { ...scope, vdom: 'vd1' } })).toBe('backend (vd1)')
    expect(directPlace({ service: DNS_TLS, scope: { vdom: 'root' } })).toBe('')
    expect(directPlace({ service: DNS_TLS, scope: { vdom: 'vd1' } })).toBe('vd1')

    const root = option(scope)
    const vd1 = option({ vdom: 'vd1' })
    expect(optionPlace(root, [root])).toBe('backend')
    expect(optionPlace(root, [root, vd1])).toBe('backend (root)')
    expect(optionPlace(vd1, [root, vd1])).toBe('vd1')
  })

  it('has the way from the virtual servers to the certificate', () => {
    const scope = { profile: 'backend', vdom: 'vd1' }
    const used = option(scope, { pools: 'pool-1, pool-2', certificate: 'www-1' }, [
      'vd1: a-vs',
      'vd1: b-vs',
    ])
    expect(profileSteps(used, '、').map((s) => [s.kind, s.name])).toEqual([
      ['server', 'a-vs (vd1)、b-vs (vd1)'],
      ['pool', 'pool-1, pool-2'],
      ['serverProfile', 'backend'],
      ['certificate', 'www-1'],
    ])
    expect(profileSteps(option(scope), '、').map((s) => s.name)).toEqual([
      null,
      null,
      'backend',
      null,
    ])
  })

  it('tells which DNS services are on', () => {
    expect(dnsPorts(option({}, { dot: '853' }))).toEqual({ dot: '853', dohs: null })
  })

  it('starts the SSL Check address of DNS from what the device answers on (WP-4n3)', () => {
    const target = { host: '10.16.0.163', ip: null, port: 443 }
    const dot = option({}, { dot: '853', dohs: '8443' })
    const at = (over: object, vdom = 'root', of: ScopeOption | null = dot, name = 'a.example') =>
      dnsCheckAddress({ ...target, ...over }, vdom, of, name || null)
    expect(at({})).toBe('a.example@10.16.0.163:853')
    expect(at({ host: 'adc.example', ip: '2001:db8::1' })).toBe('a.example@[2001:db8::1]:853')
    expect(at({}, 'root', option({}, { dohs: '8443' }))).toBe('a.example@10.16.0.163:8443')
    // Never read; a certificate without a domain to ask for.
    expect(at({}, 'root', null, '')).toBe('10.16.0.163:853')
    // The GUI answers there; another VDOM's interfaces; no IP known.
    expect(at({}, 'root', option({}, { dohs: '443' }))).toBeNull()
    expect(at({}, 'vd1')).toBeNull()
    expect(at({ host: 'adc.example' })).toBeNull()
  })

  it('refuses a certificate that DNS over TLS cannot use (WP-4n3)', () => {
    const now = Date.parse('2026-12-31T00:00:00Z')
    const certificate = (server_auth: boolean | null, not_after: string) =>
      ({ current_version: { server_auth, not_after } }) as unknown as Certificate
    const good = '2027-02-02T00:00:00Z'
    expect(certificateProblems(DNS_TLS, certificate(true, good), now)).toEqual([])
    expect(certificateProblems(DNS_TLS, certificate(null, good), now)).toEqual([])
    expect(certificateProblems(DNS_TLS, null, now)).toEqual([])
    const bad = certificate(false, '2026-12-30T00:00:00Z')
    expect(certificateProblems(DNS_TLS, bad, now)).toEqual(['notForServers', 'expired'])
    expect(certificateProblems(SERVER_SSL, bad, now)).toEqual([])
  })

  it('warns of what the setting or the servers behind cannot do with a certificate', () => {
    const certificate = (client_auth: boolean | null, chain_length: number) =>
      ({ current_version: { client_auth, chain_length } }) as unknown as Certificate
    expect(certificateNotes(SERVER_SSL, certificate(false, 1))).toEqual([
      'notForClients',
      'chainBehind',
    ])
    expect(certificateNotes(SERVER_SSL, certificate(true, 0))).toEqual([])
    // Not known: nothing to warn of.
    expect(certificateNotes(SERVER_SSL, certificate(null, 0))).toEqual([])
    expect(certificateNotes(DNS_TLS, certificate(false, 1))).toEqual(['chainNotSent'])
    expect(certificateNotes('cert_group', certificate(false, 1))).toEqual([])
    expect(certificateNotes(SERVER_SSL, null)).toEqual([])
  })
})
