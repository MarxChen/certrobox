import { describe, expect, it } from 'vitest'

import type { Certificate } from '@/api/certificates'
import type { ScopeOption } from '@/api/targets'

import {
  DNS_TLS,
  SERVER_SSL,
  certificateNotes,
  directPlace,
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
