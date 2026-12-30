import { describe, expect, it } from 'vitest'

import type { Certificate } from '@/api/certificates'
import type { ServerCheck, Target } from '@/api/targets'
import type { TopologyBinding, TopologyJob } from '@/api/topology'

import {
  COLUMN_GAP,
  NODE_HEIGHT,
  NODE_WIDTH,
  ROW_GAP,
  certificateGraph,
  clampPercent,
  confirmedByCheck,
  defaultZoomMenu,
  OPEN_MARGIN,
  openingViewport,
  edgeClass,
  heightsChanged,
  measuredHeights,
  MINIMAP_MIN_CARDS,
  overviewGraph,
  restack,
  serviceLevel,
  showMinimap,
  targetGraph,
  targetLevel,
  viewFromQuery,
  WHEEL_ZOOM,
  worstLevel,
} from './topology'

function cert(overrides: Partial<Certificate> = {}): Certificate {
  return {
    id: 'c1',
    tenant_id: 't1',
    name: 'www',
    tags: [],
    site_ids: [],
    expiry_notify_days: null,
    current_version: {
      id: 'v2',
      version_no: 2,
      is_current: true,
      fingerprint_sha256: 'a'.repeat(64),
      subject_dn: 'CN=www',
      issuer_dn: 'CN=CA',
      serial_number: '01',
      not_before: '2026-01-01T00:00:00Z',
      not_after: '2027-01-01T00:00:00Z',
      san: [],
      chain_length: 1,
      source: 'upload',
      key_reused: false,
      created_at: '2026-01-01T00:00:00Z',
    },
    created_at: '2026-01-01T00:00:00Z',
    updated_at: '2026-01-01T00:00:00Z',
    days_remaining: 200,
    expiry_status: 'valid',
    threshold_days: 30,
    urgent_days: 7,
    version_count: 2,
    pending_csr: false,
    ...overrides,
  }
}

function target(overrides: Partial<Target> = {}): Target {
  return {
    id: 'tg1',
    tenant_id: 't1',
    site_id: 's1',
    name: 'fw1',
    kind: 'fortigate',
    host: '172.16.0.252',
    port: 443,
    ip: null,
    params: {},
    credential_set: true,
    credential_set_at: null,
    credential_public: {},
    tls_pins: [],
    tls_pin_info: [],
    ssh_host_key_set: false,
    locked_at: null,
    lock_code: null,
    lock_job_id: null,
    binding_count: 1,
    created_at: '2026-01-01T00:00:00Z',
    updated_at: '2026-01-01T00:00:00Z',
    ...overrides,
  }
}

function job(overrides: Partial<TopologyJob> = {}): TopologyJob {
  return {
    id: 'j1',
    status: 'done',
    outcome: 'success',
    code: null,
    created_at: '2026-12-01T00:00:00Z',
    finished_at: '2026-12-01T00:01:00Z',
    ...overrides,
  }
}

function binding(overrides: Partial<TopologyBinding> = {}): TopologyBinding {
  return {
    id: 'b1',
    tenant_id: 't1',
    target_id: 'tg1',
    target_name: 'fw1',
    target_kind: 'fortigate',
    site_id: 's1',
    service: 'management',
    scope: {},
    certificate_id: 'c1',
    certificate_name: 'www',
    confirm: null,
    check_address: null,
    check_state: 'not_set',
    check_result: null,
    checked_at: null,
    current_version_id: 'v2',
    observed_fingerprint: null,
    observed_at: null,
    agent_id: null,
    created_at: '2026-01-01T00:00:00Z',
    updated_at: '2026-01-01T00:00:00Z',
    last_job: job(),
    ...overrides,
  }
}

const SITES = [
  { id: 's1', name: 'DC1' },
  { id: 's2', name: 'DC2' },
]

describe('status (W4-Q4 A)', () => {
  it('a service shows its last push, grey when never pushed', () => {
    expect(serviceLevel(binding())).toBe('valid')
    expect(serviceLevel(binding({ last_job: job({ outcome: 'rolled_back' }) }))).toBe('expired')
    expect(serviceLevel(binding({ last_job: job({ outcome: 'failed_unchanged' }) }))).toBe(
      'critical',
    )
    expect(serviceLevel(binding({ last_job: job({ status: 'running', outcome: null }) }))).toBe(
      'running',
    )
    expect(serviceLevel(binding({ last_job: null }))).toBe('unknown')
  })

  it('a device shows the worst of its services, or pushing while locked', () => {
    expect(worstLevel(['valid', 'expired', 'unknown'])).toBe('expired')
    expect(worstLevel(['valid', 'critical'])).toBe('critical')
    expect(worstLevel([])).toBe('unknown')
    const failed = binding({ last_job: job({ outcome: 'rollback_failed' }) })
    expect(targetLevel(target(), [binding(), failed])).toBe('critical')
    expect(targetLevel(target({ locked_at: '2026-12-13T00:00:00Z' }), [binding()])).toBe('running')
  })

  it('failed and rolled back lines take their status color', () => {
    expect(edgeClass('critical')).toContain('crx-canvas__edge--failed')
    expect(edgeClass('expired')).toContain('crx-canvas__edge--rolled-back')
    expect(edgeClass('valid')).toBe('crx-canvas__edge')
  })
})

describe('opening at the saved zoom (M5 WP-2g G-1)', () => {
  // The drawing spans x 0..820 and y -40..200 (820 x 240).
  const boxes = [
    { x: 0, y: 0, width: 300, height: 200 },
    { x: 420, y: -40, width: 400, height: 100 },
  ]
  const wide = { width: 1600, height: 800 }

  it('fits the view for "fit" or an empty drawing', () => {
    expect(openingViewport(boxes, 'fit', wide)).toBeNull()
    expect(openingViewport([], 80, wide)).toBeNull()
  })

  it('centres a drawing smaller than the canvas', () => {
    expect(openingViewport(boxes, 100, wide)).toEqual({ x: 390, y: 320, zoom: 1 })
    // 656 x 192 at 80%.
    expect(openingViewport(boxes, 80, wide)).toEqual({ x: 472, y: 336, zoom: 0.8 })
  })

  it('starts a drawing larger than the canvas from its top left, past the margin', () => {
    expect(openingViewport(boxes, 100, { width: 600, height: 200 })).toEqual({
      x: OPEN_MARGIN,
      y: OPEN_MARGIN + 40,
      zoom: 1,
    })
  })

  it('keeps a stored percentage within the canvas limits', () => {
    expect(openingViewport(boxes, 500, wide)?.zoom).toBe(2)
  })

  it('keeps a typed percentage within the canvas limits', () => {
    expect(clampPercent(5)).toBe(20)
    expect(clampPercent(87.6)).toBe(88)
    expect(clampPercent(500)).toBe(200)
  })
})

describe('default zoom menu (M5 WP-2h H-2)', () => {
  it('offers two items while the default is "fit"', () => {
    expect(defaultZoomMenu('fit', 85)).toEqual([
      { key: 'current', disabled: false },
      { key: 'default', disabled: false },
    ])
  })

  it('adds "reset" while the default is a percentage', () => {
    expect(defaultZoomMenu(85, 102)).toEqual([
      { key: 'current', disabled: false },
      { key: 'default', disabled: false },
      { key: 'reset', disabled: false },
    ])
  })

  it('greys out saving and going back when the default is already shown', () => {
    expect(defaultZoomMenu(85, 85)).toEqual([
      { key: 'current', disabled: true },
      { key: 'default', disabled: true },
      { key: 'reset', disabled: false },
    ])
  })
})

describe('SSL Check after an unconfirmed push (M5 WP-2f K-3)', () => {
  // The push finished 2026-12-01T00:01:00Z (job() default).
  const written = job({ outcome: 'written_unconfirmed' })
  const checked = (at: string | null, state: TopologyBinding['check_state'] = 'match') =>
    binding({ last_job: written, check_state: state, checked_at: at })

  it('counts as confirmed when a later SSL Check found the current version', () => {
    expect(confirmedByCheck(checked('2026-12-01T00:05:00Z'))).toBe(true)
    expect(serviceLevel(checked('2026-12-01T00:05:00Z'))).toBe('valid')
    expect(targetLevel(target(), [checked('2026-12-01T00:05:00Z')])).toBe('valid')
  })

  it('keeps the push result when the check is older, not a match or missing', () => {
    expect(confirmedByCheck(checked('2026-11-30T23:00:00Z'))).toBe(false)
    expect(serviceLevel(checked('2026-11-30T23:00:00Z'))).toBe('urgent')
    expect(confirmedByCheck(checked('2026-12-01T00:05:00Z', 'mismatch'))).toBe(false)
    expect(confirmedByCheck(checked('2026-12-01T00:05:00Z', 'older'))).toBe(false)
    expect(confirmedByCheck(checked(null, 'not_checked'))).toBe(false)
  })

  it('also after a push that some virtual servers did not confirm (M5 WP-4m)', () => {
    const partly = { last_job: job({ outcome: 'partly_confirmed' }) }
    const later = { check_state: 'match', checked_at: '2026-12-01T00:05:00Z' } as const
    expect(serviceLevel(binding({ ...partly, ...later }))).toBe('valid')
    expect(serviceLevel(binding({ ...partly, ...later, check_state: 'mismatch' }))).toBe('critical')
  })

  it('applies to those two only', () => {
    for (const outcome of ['unconfirmed', 'rolled_back', 'failed_unchanged'] as const) {
      const b = binding({
        last_job: job({ outcome }),
        check_state: 'match',
        checked_at: '2026-12-01T00:05:00Z',
      })
      expect(confirmedByCheck(b)).toBe(false)
    }
  })
})

describe('the SSL Check counts too (M5 WP-4q2)', () => {
  const level = (outcome: TopologyJob['outcome'], check_state: TopologyBinding['check_state']) =>
    serviceLevel(binding({ last_job: job({ outcome }), check_state }))

  it('a service is as bad as its SSL Check after a push that wrote the certificate', () => {
    expect(level('success', 'match')).toBe('valid')
    expect(level('success', 'older')).toBe('soon')
    expect(level('already_current', 'unreachable')).toBe('urgent')
    expect(level('success', 'mismatch')).toBe('critical')
    expect(targetLevel(target(), [binding({ check_state: 'mismatch' })])).toBe('critical')
  })

  it('never better than its push, and not changed by a check that measured nothing', () => {
    expect(level('failed_unchanged', 'match')).toBe('critical')
    expect(level('unconfirmed', 'older')).toBe('urgent')
    expect(level('success', 'not_checked')).toBe('valid')
    expect(level('success', 'not_set')).toBe('valid')
  })

  it('not while the certificate is not expected on the device', () => {
    expect(level('rolled_back', 'mismatch')).toBe('expired')
    expect(serviceLevel(binding({ last_job: null, check_state: 'mismatch' }))).toBe('unknown')
    const running = job({ status: 'running', outcome: null })
    expect(serviceLevel(binding({ last_job: running, check_state: 'mismatch' }))).toBe('running')
  })
})

describe('certificate view', () => {
  const graph = certificateGraph({
    certificate: cert(),
    bindings: [
      binding(),
      binding({ id: 'b2', service: 'sslvpn', current_version_id: 'v1', last_job: null }),
      binding({ id: 'b3', target_id: 'tg2', target_name: 'pve', site_id: 's2' }),
    ],
    targets: [target(), target({ id: 'tg2', name: 'pve', site_id: 's2', kind: 'proxmox' })],
    sites: SITES,
  })

  it('lays out certificate → services → devices in three columns', () => {
    expect(graph.columns.map((c) => [c.kind, c.count])).toEqual([
      ['certificate', 1],
      ['service', 3],
      ['target', 2],
    ])
    // Service cards are wider (M5 WP-2d follow-up), so the device column starts further right.
    const serviceX = NODE_WIDTH.certificate + COLUMN_GAP
    expect(graph.columns.map((c) => c.x)).toEqual([
      0,
      serviceX,
      serviceX + NODE_WIDTH.service + COLUMN_GAP,
    ])
    expect(graph.columns.map((c) => c.width)).toEqual([300, 400, 300])
    const services = graph.nodes.filter((n) => n.kind === 'service')
    expect(services.map((n) => n.y)).toEqual([...services.map((n) => n.y)].sort((a, b) => a - b))
    // Shorter columns are centred on the tallest one.
    const [root] = graph.nodes.filter((n) => n.kind === 'certificate')
    expect(root?.y).toBeGreaterThan(services[0]?.y ?? 0)
  })

  it('links each service to the certificate and to its device', () => {
    expect(graph.edges.map((e) => [e.source, e.target])).toEqual([
      ['certificate:c1', 'service:b1'],
      ['service:b1', 'target:tg1'],
      ['certificate:c1', 'service:b2'],
      ['service:b2', 'target:tg1'],
      ['certificate:c1', 'service:b3'],
      ['service:b3', 'target:tg2'],
    ])
  })

  it('tells the version on the device, the site and the links', () => {
    const byId = new Map(graph.nodes.map((n) => [n.id, n]))
    expect(byId.get('service:b1')?.rows?.map((r) => r.versionState)).toEqual(['current'])
    expect(byId.get('service:b2')?.rows?.map((r) => r.versionState)).toEqual(['older'])
    expect(byId.get('service:b2')?.linkId).toBeNull()
    expect(byId.get('service:b1')?.linkId).toBe('j1')
    expect(byId.get('target:tg2')?.siteName).toBe('DC2')
    expect(byId.get('target:tg1')?.level).toBe('unknown')
    expect(byId.get('certificate:c1')?.level).toBe('valid')
  })
})

describe('device view', () => {
  it('lays out device → services → certificates; unreadable certificates have a name only', () => {
    const graph = targetGraph({
      target: target(),
      bindings: [
        binding({ id: 'b2', service: 'sslvpn', certificate_id: 'c9', certificate_name: 'vpn' }),
        binding(),
      ],
      certificates: [cert({ expiry_status: 'urgent' })],
      sites: SITES,
    })
    expect(graph.columns.map((c) => c.kind)).toEqual(['target', 'service', 'certificate'])
    expect(graph.nodes.filter((n) => n.kind === 'service').map((n) => n.id)).toEqual([
      'service:b1',
      'service:b2',
    ])
    const certs = graph.nodes.filter((n) => n.kind === 'certificate')
    expect(certs.map((n) => [n.id, n.level, n.linkId])).toEqual([
      ['certificate:c1', 'urgent', 'c1'],
      ['certificate:c9', 'unknown', null],
    ])
    expect(certs[1]?.certificateName).toBe('vpn')
    expect(graph.edges.filter((e) => e.source === 'target:tg1')).toHaveLength(2)
  })
})

describe('FortiADC: a card per virtual server (M5 WP-4q)', () => {
  const READ_AT = '2026-12-29T10:00:00Z'
  const check = (server: string, check_state: ServerCheck['check_state']): ServerCheck => ({
    server,
    confirm: null,
    check_state,
    check_result: null,
    checked_at: '2026-12-01T00:05:00Z',
    observed_fingerprint: null,
    observed_at: null,
  })
  const member = (id: string, number: number, overrides: Partial<TopologyBinding>) =>
    binding({
      id,
      service: 'cert_group',
      scope: { vdom: 'global', group: 'sites', member: number },
      usage: { used_by: ['vd1: www-vs', 'root: www-vs'], read_at: READ_AT, certificates: 2 },
      ...overrides,
    })
  // Two virtual servers share a group of two certificates; one of them did not confirm the first.
  const www = member('b1', 1, {
    last_job: job({ outcome: 'partly_confirmed' }),
    checks: [check('root: www-vs', 'match'), check('vd1: www-vs', 'mismatch')],
  })
  const api = member('b2', 2, {
    certificate_id: 'c2',
    certificate_name: 'api',
    last_job: job({ id: 'j2' }),
  })
  const data = {
    bindings: [www, api, binding({ id: 'b3' })],
    certificates: [cert(), cert({ id: 'c2', name: 'api' })],
    targets: [target()],
    sites: SITES,
    total: 3,
    limit: 200,
  }
  const ROOT = 'service:tg1:root%3A%20www-vs'
  const VD1 = 'service:tg1:vd1%3A%20www-vs'

  it('has all certificates of the server, and one line to the device', () => {
    const graph = overviewGraph(data, 'certificate')
    const cards = graph.nodes.filter((n) => n.kind === 'service')
    expect(cards.map((n) => [n.id, n.level, n.rows?.map((r) => r.binding.id)])).toEqual([
      [ROOT, 'valid', ['b1', 'b2']],
      [VD1, 'critical', ['b1', 'b2']],
      ['service:b3', 'valid', ['b3']],
    ])
    expect(graph.columns[1]?.count).toBe(3)
    // Several pushes: each certificate links to its own.
    expect(cards.map((n) => n.linkId)).toEqual([null, null, 'j1'])
    expect(graph.edges.map((e) => [e.source, e.target, e.level])).toEqual([
      ['certificate:c1', ROOT, 'valid'],
      ['certificate:c2', ROOT, 'valid'],
      [ROOT, 'target:tg1', 'valid'],
      ['certificate:c1', VD1, 'critical'],
      ['certificate:c2', VD1, 'valid'],
      [VD1, 'target:tg1', 'critical'],
      ['certificate:c1', 'service:b3', 'valid'],
      ['service:b3', 'target:tg1', 'valid'],
    ])
    expect(new Set(graph.edges.map((e) => e.id)).size).toBe(graph.edges.length)
    expect(graph.nodes.find((n) => n.kind === 'target')?.level).toBe('critical')
    // The list below the canvas shows the push by itself: it was only partly confirmed.
    expect(cards[1]?.rows?.map((r) => r.pushLevel)).toEqual(['urgent', 'valid'])
  })

  it('has them after the other services in the device view', () => {
    const graph = overviewGraph(data, 'target')
    const cards = graph.nodes.filter((n) => n.kind === 'service')
    expect(cards.map((n) => n.id)).toEqual(['service:b3', ROOT, VD1])
    expect(graph.edges.map((e) => [e.source, e.target]).slice(2, 5)).toEqual([
      ['target:tg1', ROOT],
      [ROOT, 'certificate:c1'],
      [ROOT, 'certificate:c2'],
    ])
  })

  it('keeps servers of the same name on two devices apart', () => {
    const other = member('b4', 1, { target_id: 'tg2', target_name: 'fw2' })
    const two = { ...data, bindings: [www, other], targets: [target(), target({ id: 'tg2' })] }
    const cards = overviewGraph(two, 'certificate').nodes.filter((n) => n.kind === 'service')
    expect(cards.map((n) => n.rows?.map((r) => r.binding.id))).toEqual([
      ['b1'],
      ['b1'],
      ['b4'],
      ['b4'],
    ])
  })

  it('has a card per binding when no virtual server is known', () => {
    const unused = { used_by: [], read_at: READ_AT }
    const bindings = [member('b1', 1, { usage: null }), member('b2', 2, { usage: unused })]
    const cards = overviewGraph({ ...data, bindings }, 'certificate').nodes.filter(
      (n) => n.kind === 'service',
    )
    expect(cards.map((n) => n.id)).toEqual(['service:b1', 'service:b2'])
  })
})

describe('overview (everything the caller can read)', () => {
  // Two certificates share fw1; the API sends bindings by certificate name, target, service.
  const data = {
    bindings: [
      binding(),
      binding({ id: 'b2', target_id: 'tg2', target_name: 'pve', site_id: 's2' }),
      binding({ id: 'b3', service: 'sslvpn', certificate_id: 'c2', certificate_name: 'vpn' }),
      binding({ id: 'b4', certificate_id: 'c9', certificate_name: 'hidden', target_id: 'tg2' }),
    ],
    certificates: [cert(), cert({ id: 'c2', name: 'vpn', expiry_status: 'expired' })],
    targets: [target(), target({ id: 'tg2', name: 'pve', site_id: 's2' })],
    sites: SITES,
    total: 4,
    limit: 200,
  }

  it('from certificates: every certificate, its services grouped, each device once', () => {
    const graph = overviewGraph(data, 'certificate')
    expect(graph.columns.map((c) => [c.kind, c.count])).toEqual([
      ['certificate', 3],
      ['service', 4],
      ['target', 2],
    ])
    const ids = (kind: string) => graph.nodes.filter((n) => n.kind === kind).map((n) => n.id)
    expect(ids('certificate')).toEqual(['certificate:c1', 'certificate:c2', 'certificate:c9'])
    expect(ids('service')).toEqual(['service:b1', 'service:b2', 'service:b3', 'service:b4'])
    expect(ids('target')).toEqual(['target:tg1', 'target:tg2'])
    expect(graph.edges.filter((e) => e.target === 'target:tg1').map((e) => e.source)).toEqual([
      'service:b1',
      'service:b3',
    ])
    // A certificate the caller cannot read: name only, grey, no link.
    const hidden = graph.nodes.find((n) => n.id === 'certificate:c9')
    expect([hidden?.certificateName, hidden?.level, hidden?.linkId]).toEqual(['hidden', 'unknown', null])
    expect(graph.nodes.find((n) => n.id === 'certificate:c2')?.level).toBe('expired')
  })

  it('from devices: devices by name, services by service, certificates once', () => {
    const graph = overviewGraph(data, 'target')
    expect(graph.columns.map((c) => [c.kind, c.count])).toEqual([
      ['target', 2],
      ['service', 4],
      ['certificate', 3],
    ])
    const ids = (kind: string) => graph.nodes.filter((n) => n.kind === kind).map((n) => n.id)
    expect(ids('target')).toEqual(['target:tg1', 'target:tg2'])
    expect(ids('service')).toEqual(['service:b1', 'service:b3', 'service:b2', 'service:b4'])
    expect(ids('certificate')).toEqual(['certificate:c1', 'certificate:c2', 'certificate:c9'])
    expect(graph.edges[0]).toMatchObject({ source: 'target:tg1', target: 'service:b1' })
  })
})

describe('stacking with drawn heights (M5 WP-2d, F-2)', () => {
  const graph = certificateGraph({
    certificate: cert(),
    bindings: [
      binding(),
      binding({ id: 'b2', service: 'sslvpn' }),
      binding({ id: 'b3', target_id: 'tg2', target_name: 'pve', site_id: 's2' }),
    ],
    targets: [target(), target({ id: 'tg2', name: 'pve', site_id: 's2', kind: 'proxmox' })],
    sites: SITES,
  })
  const services = (g: typeof graph) => g.nodes.filter((n) => n.kind === 'service')

  it('keeps the estimated layout when nothing was measured', () => {
    expect(restack(graph, new Map())).toEqual(graph)
  })

  it('moves the next card below a taller one, ROW_GAP apart, and centres again', () => {
    const tall = 180
    const out = restack(graph, new Map([['service:b1', tall]]))
    const ys = services(out).map((n) => n.y)
    expect(ys.length).toBe(3)
    expect((ys[1] ?? 0) - (ys[0] ?? 0)).toBe(tall + ROW_GAP)
    expect((ys[2] ?? 0) - (ys[1] ?? 0)).toBe(NODE_HEIGHT.service + ROW_GAP)
    // The tallest column grew, so the shorter ones are centred lower.
    const root = (g: typeof graph) => g.nodes.find((n) => n.kind === 'certificate')?.y ?? 0
    expect(root(out)).toBeGreaterThan(root(graph))
    // Same nodes, columns and edges otherwise.
    expect(out.edges).toBe(graph.edges)
    expect(out.nodes.map((n) => n.id)).toEqual(graph.nodes.map((n) => n.id))
  })

  it('reads card heights from the measured size of the internal nodes', () => {
    // Shape of Vue Flow's internal nodes (`getInternalNode(id).measured`); the WP-2d version read
    // a `dimensions` field the library does not set, so nothing was ever restacked.
    expect(
      measuredHeights([
        { id: 'service:b1', type: 'card', measured: { width: 400, height: 131.2 } },
        { id: 'column:0', type: 'title', measured: { width: 300, height: 30 } },
        { id: 'service:b2', type: 'card', measured: { width: 400, height: 0 } },
        { id: 'service:b3', type: 'card', measured: {} },
        { id: 'service:b4', type: 'card' },
      ]),
    ).toEqual(new Map([['service:b1', 132]]))
  })

  it('restacks only when a height differs from the one the layout used', () => {
    const used = new Map([['service:b1', 132]])
    expect(heightsChanged(used, new Map([['service:b1', 132]]))).toBe(false)
    expect(heightsChanged(used, new Map())).toBe(false)
    expect(heightsChanged(used, new Map([['service:b1', 108]]))).toBe(true)
    expect(heightsChanged(used, new Map([['service:b2', 104]]))).toBe(true)
  })
})

describe('minimap', () => {
  it('appears only when there are more than 10 cards', () => {
    const graph = (cards: number) => ({
      nodes: Array.from({ length: cards }, (_, i) => ({ id: `n${i}` })),
      edges: [],
      columns: [],
    }) as unknown as Parameters<typeof showMinimap>[0]
    expect(MINIMAP_MIN_CARDS).toBe(10)
    expect(showMinimap(graph(3))).toBe(false)
    expect(showMinimap(graph(10))).toBe(false)
    expect(showMinimap(graph(11))).toBe(true)
  })
})

describe('wheel', () => {
  it('zooms only with Ctrl + wheel or a pinch, and leaves a plain wheel to the page', () => {
    expect(WHEEL_ZOOM).toEqual({
      zoomOnScroll: false,
      zoomOnPinch: true,
      preventScrolling: false,
      zoomActivationKeyCode: null,
    })
  })
})

describe('URL', () => {
  it('reads the view and the object from the query', () => {
    expect(viewFromQuery({ certificate: 'c1' })).toEqual({ view: 'certificate', id: 'c1' })
    expect(viewFromQuery({ target: 'tg1' })).toEqual({ view: 'target', id: 'tg1' })
    expect(viewFromQuery({ view: 'target' })).toEqual({ view: 'target', id: null })
    expect(viewFromQuery({})).toEqual({ view: 'certificate', id: null })
    expect(viewFromQuery({ certificate: ['a', 'b'] })).toEqual({ view: 'certificate', id: null })
  })
})
