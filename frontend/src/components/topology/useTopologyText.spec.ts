import { describe, expect, it } from 'vitest'

import type { TopologyBinding } from '@/api/topology'
import type { TopologyNode } from '@/composables/topology'

import { groupLines, serviceUsage, shortTime, titleScope } from './useTopologyText'

/** Echoes the key and its values, so the tests see what would be translated. */
const t = (key: string, values: Record<string, unknown> = {}) =>
  `${key}${Object.keys(values).length ? JSON.stringify(values) : ''}`

const READ_AT = new Date(2026, 11, 21, 9, 19, 47).toISOString()

function serviceNode(binding: Partial<TopologyBinding>): TopologyNode {
  return {
    id: 'svc',
    kind: 'service',
    column: 1,
    x: 0,
    y: 0,
    level: 'valid',
    linkId: null,
    binding: {
      service: 'sni',
      scope: { sni: 'SNI_a', domain: '.*' },
      target_name: 'FWB-7611',
      ...binding,
    } as TopologyBinding,
  }
}

describe('M5 WP-2e shortTime', () => {
  it('shows month/day hour:minute in local time', () => {
    expect(shortTime(READ_AT)).toBe('12/21 09:19')
  })

  it('returns an unreadable value as it is', () => {
    expect(shortTime('not a time')).toBe('not a time')
  })
})

describe('M5 WP-4d FortiADC certificate group cards', () => {
  const scope = { vdom: 'root', group: 'crx-lab-group', member: 2 }

  it('leaves the member and the VDOM out of the title, for this service only', () => {
    expect(titleScope('cert_group', scope)).toEqual({ group: 'crx-lab-group' })
    expect(titleScope('sslvpn', { vdom: 'root' })).toEqual({ vdom: 'root' })
    expect(titleScope('management', null)).toEqual({})
  })

  it('tells the bindings of one group apart by their certificate', () => {
    const node = serviceNode({ service: 'cert_group', scope, certificate_name: 'api-example' })
    expect(groupLines(node, t)).toEqual({
      certificate: 'topology.node.boundCertificate{"name":"api-example"}',
      vdom: 'topology.node.vdom{"name":"root"}',
    })
  })

  it('says that every VDOM shares a global group (M5 WP-4i)', () => {
    const node = serviceNode({ service: 'cert_group', scope: { ...scope, vdom: 'global' } })
    expect(groupLines(node, t)?.vdom).toBe('topology.node.globalGroup')
  })

  it('adds nothing to other cards', () => {
    expect(groupLines(serviceNode({}), t)).toBeNull()
    expect(groupLines({ ...serviceNode({ service: 'cert_group' }), kind: 'target' }, t)).toBeNull()
  })
})

describe('M5 WP-2e serviceUsage', () => {
  it('names the server policies using the SNI configuration, with the read time', () => {
    const usage = serviceUsage(
      serviceNode({ usage: { used_by: ['policy_161', 'policy_162'], read_at: READ_AT } }),
      t,
    )
    expect(usage?.warn).toBe(false)
    expect(usage?.text).toContain('topology.node.readAt')
    expect(usage?.text).toContain('topology.node.usedBy')
    expect(usage?.text).toContain('policy_161, policy_162')
    expect(usage?.text).toContain('12/21 09:19')
  })

  it('warns when no server policy uses it', () => {
    const usage = serviceUsage(serviceNode({ usage: { used_by: [], read_at: READ_AT } }), t)
    expect(usage?.warn).toBe(true)
    expect(usage?.text).toContain('topology.node.unused')
  })

  it('names the virtual servers using a FortiADC certificate group (M5 WP-4)', () => {
    const group = {
      service: 'cert_group',
      scope: { vdom: 'root', group: 'crx-lab-group', member: 1 },
      target_name: 'FADC-768',
    }
    const usage = serviceUsage(
      serviceNode({ ...group, usage: { used_by: ['crx-lab-vs'], read_at: READ_AT } }),
      t,
    )
    expect(usage?.warn).toBe(false)
    expect(usage?.text).toContain('topology.node.usedByVirtualServer')
    expect(usage?.text).toContain('crx-lab-vs')
    const idle = serviceUsage(
      serviceNode({ ...group, usage: { used_by: [], read_at: READ_AT } }),
      t,
    )
    expect(idle?.warn).toBe(true)
    expect(idle?.text).toContain('topology.node.unusedGroup')
  })

  it('shows nothing without a stored read, for other services and other cards', () => {
    expect(serviceUsage(serviceNode({ usage: null }), t)).toBeNull()
    expect(serviceUsage(serviceNode({}), t)).toBeNull()
    const read = { used_by: [], read_at: READ_AT }
    expect(serviceUsage(serviceNode({ service: 'server_policy', usage: read }), t)).toBeNull()
    const target: TopologyNode = { ...serviceNode({ usage: read }), kind: 'target' }
    expect(serviceUsage(target, t)).toBeNull()
  })
})
