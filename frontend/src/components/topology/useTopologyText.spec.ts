import { describe, expect, it } from 'vitest'

import type { TopologyBinding } from '@/api/topology'
import { bindingRows } from '@/composables/bindingRows'
import type { TopologyNode } from '@/composables/topology'

import { groupLines, serviceUsage, shortTime, sniTags } from './useTopologyText'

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
    rows: bindingRows([
      {
        service: 'sni',
        scope: { sni: 'SNI_a', domain: '.*' },
        target_name: 'FWB-7611',
        ...binding,
      } as TopologyBinding,
    ]).map((row) => ({ ...row, level: 'valid', pushLevel: 'valid', versionState: 'current' })),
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

describe('M5 WP-4j FortiADC virtual server cards', () => {
  const card = {
    service: 'cert_group',
    scope: { vdom: 'vd1', group: 'crx-lab-group', member: 2 },
    certificate_name: 'api-example',
  }
  const lines = ['topology.node.group{"name":"crx-lab-group"}']
  const usage = { used_by: ['vd1: www-vs'], read_at: READ_AT }

  it('has the certificate group below the title', () => {
    expect(groupLines(serviceNode({ ...card, usage }), t)).toEqual(lines)
  })

  it('is marked for several certificates, and for a client that has to ask (M5 WP-4q2)', () => {
    const tags = (more: object) => sniTags(serviceNode({ ...card, usage: { ...usage, ...more } }))
    expect(tags({})).toEqual([])
    expect(tags({ certificates: 1, client_sni: [false] })).toEqual([])
    // The group's other certificate has no binding, or its card is about one certificate only.
    expect(tags({ certificates: 2, client_sni: [false] })).toEqual(['multi_cert'])
    expect(tags({ certificates: 1, client_sni: [true] })).toEqual(['sni'])
    expect(tags({ certificates: 3, client_sni: [true] })).toEqual(['multi_cert', 'sni'])
    // Bound, but added by the next push only: the device has one yet.
    const node = serviceNode({ ...card, usage })
    const rows = [...(node.rows ?? []), ...(node.rows ?? [])]
    expect(sniTags({ ...node, rows })).toEqual(['multi_cert'])
    // FortiWeb's SNI service says so itself.
    expect(sniTags(serviceNode({ usage: { ...usage, certificates: 2 } }))).toEqual([])
  })

  it('adds the VDOM only when the title cannot tell it, and never `global`', () => {
    expect(groupLines(serviceNode(card), t)).toEqual([...lines, 'topology.node.vdom{"name":"vd1"}'])
    const global = { ...card, scope: { ...card.scope, vdom: 'global' } }
    expect(groupLines(serviceNode(global), t)).toEqual(lines)
  })

  it('adds nothing to other cards', () => {
    expect(groupLines(serviceNode({}), t)).toEqual([])
    expect(groupLines({ ...serviceNode(card), kind: 'target' }, t)).toEqual([])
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

  it('says when a FortiADC was read, and warns when no virtual server uses the group', () => {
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
    // The title names the virtual servers (M5 WP-4j).
    expect(usage?.text).toBe('topology.node.lastRead{"time":"12/21 09:19"}')
    const idle = serviceUsage(
      serviceNode({ ...group, usage: { used_by: [], read_at: READ_AT } }),
      t,
    )
    expect(idle?.warn).toBe(true)
    expect(idle?.text).toContain('topology.node.unusedGroup')
  })

  it('names the virtual servers of a real server SSL profile (M5 WP-4n)', () => {
    const service = 'server_ssl'
    const scope = { vdom: 'vd1', profile: 'backend' }
    const read = (used_by: string[]) =>
      serviceUsage(serviceNode({ service, scope, usage: { used_by, read_at: READ_AT } }), t)
    expect(read(['vd1: www-vs'])?.warn).toBe(false)
    expect(read(['vd1: www-vs'])?.text).toContain('www-vs (vd1)')
    expect(read([])?.warn).toBe(true)
    expect(read([])?.text).toContain('topology.node.unusedProfile')
    expect(serviceUsage(serviceNode({ service: 'dns_tls', scope, usage: null }), t)).toBeNull()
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
