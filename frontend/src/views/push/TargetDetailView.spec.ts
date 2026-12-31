/**
 * M5 WP-4l, WP-4m: what the lists of a FortiADC target show, read from the mounted page, also for an
 * account that arranged the binding list before the columns for virtual servers were there.
 */

import { NDialogProvider, NMessageProvider } from 'naive-ui'
import { createPinia, setActivePinia } from 'pinia'
import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest'
import { createApp, h, nextTick, type App as VueApp } from 'vue'
import { createMemoryHistory, createRouter } from 'vue-router'

import type { Me, TableLayout } from '@/api/auth'
import type { Binding } from '@/api/targets'
import { i18n } from '@/i18n'
import { useAuthStore } from '@/stores/auth'

const { bindings, checkBinding, get, inventory } = vi.hoisted(() => ({
  bindings: vi.fn(),
  checkBinding: vi.fn(),
  get: vi.fn(),
  inventory: vi.fn(),
}))
vi.mock('@/api/targets', () => ({
  targetsApi: {
    bindings,
    checkBinding,
    get,
    inventory,
    deviceKinds: () =>
      Promise.resolve([
        {
          kind: 'fortiadc',
          inventory: true,
          services: ['management', 'cert_group'],
          credential: { properties: {} },
          params: { properties: {} },
          scopes: { cert_group: {} },
        },
      ]),
  },
}))
vi.mock('@/api/certificates', () => ({
  certificatesApi: { versions: () => Promise.resolve([]) },
}))
vi.mock('@/api/tenants', () => ({
  tenantsApi: { list: () => Promise.resolve([]) },
  sitesApi: { list: () => Promise.resolve([]) },
}))
vi.mock('@/components/push/PushJobsTable.vue', () => ({ default: { render: () => null } }))
vi.mock('@/components/push/TargetPinsCard.vue', () => ({ default: { render: () => null } }))

const { default: TargetDetailView } = await import('./TargetDetailView.vue')

/** As on the lab unit: one global group behind a virtual server of each VDOM. */
const SHARED = { group: 'sites', member: 1, vdom: 'global' }
const USED_BY = ['root: root-vs', 'vd1: vd1-vs']
const READ_AT = '2026-12-26T11:42:00Z'
const CHECK = { check_result: 'ok', checked_at: READ_AT, observed_at: READ_AT }
const BOUND = {
  id: 'b1',
  target_id: 't1',
  target_name: 'FADC-804',
  service: 'cert_group',
  scope: SHARED,
  certificate_id: 'c1',
  certificate_name: 'www.example.com',
  confirm: null,
  check_address: null,
  check_state: 'mismatch',
  checks: [
    {
      ...CHECK,
      server: USED_BY[0],
      confirm: 'www.example.com@10.16.0.64:443',
      check_state: 'match',
      observed_fingerprint: 'aa'.repeat(32),
    },
    {
      ...CHECK,
      server: USED_BY[1],
      confirm: 'www.example.com@172.16.0.164:443',
      check_state: 'mismatch',
      observed_fingerprint: 'bb'.repeat(32),
    },
  ],
  usage: {
    profiles: ['p1', 'p2'],
    used_by: USED_BY,
    read_at: READ_AT,
    addresses: ['10.16.0.64:443', '172.16.0.164:443'],
    client_sni: [false, true],
  },
} as unknown as Binding

const ADMIN: Me['roles'] = [
  {
    role: 'tenant_admin',
    tenant_id: 'o1',
    site_id: null,
    permissions: ['target.manage', 'push.execute'],
  },
]

let app: VueApp | null = null
let el: HTMLElement

async function settle(): Promise<void> {
  for (let i = 0; i < 12; i++) {
    await Promise.resolve()
    await nextTick()
  }
}

async function open(
  rows: Binding[],
  tables: Record<string, TableLayout> = {},
  roles: Me['roles'] = [],
): Promise<void> {
  bindings.mockResolvedValue(rows)
  const pinia = createPinia()
  setActivePinia(pinia)
  const preferences = { theme: 'light', table_density: 'compact', tables }
  useAuthStore().me = { roles, preferences } as unknown as Me
  const page = { render: () => null }
  const router = createRouter({
    history: createMemoryHistory(),
    routes: [
      { path: '/', name: 'target-detail', component: page },
      { path: '/certificates/:id', name: 'certificate-detail', component: page },
    ],
  })
  el = document.createElement('div')
  document.body.append(el)
  app = createApp({
    render: () =>
      h(NMessageProvider, () => h(NDialogProvider, () => h(TargetDetailView, { id: 't1' }))),
  })
  app.use(pinia).use(i18n).use(router).mount(el)
  await settle()
}

const table = (key: string) => {
  const found = el.querySelector(`[data-table-key="${key}"]`)
  if (!found) throw new Error(`no table ${key}`)
  return found
}
const titles = (key: string) =>
  [...table(key).querySelectorAll('th')].map((th) => th.textContent?.trim())
/** The lines of each cell of a row, by column title. */
function cells(key: string, row = 0): Record<string, string[]> {
  const tr = table(key).querySelectorAll('tbody tr')[row]
  const tds = [...(tr?.querySelectorAll('td') ?? [])]
  return Object.fromEntries(
    tds.map((td, i) => {
      const lines = [...td.querySelectorAll('div[title]')].map((div) => div.textContent ?? '')
      return [titles(key)[i], lines.length > 0 ? lines : [td.textContent ?? '']]
    }),
  )
}

beforeEach(() => {
  get.mockResolvedValue({
    id: 't1',
    tenant_id: 'o1',
    site_id: 's1',
    name: 'FADC-804',
    kind: 'fortiadc',
    params: {},
    locked_at: null,
  })
  inventory.mockResolvedValue({
    read_at: READ_AT,
    certificates: [],
    inventory: {
      truncated: false,
      objects: [],
      scopes: {
        cert_group: [
          {
            scope: SHARED,
            details: {
              certificate: 'www-20270202',
              profile: 'root: p1, vd1: p2',
              server_profiles: 'p1;p2',
              addresses: '10.16.0.64:443;172.16.0.164:443',
              client_sni: 'disable;enable',
            },
            used_by: USED_BY,
            unsupported: null,
          },
        ],
      },
    },
  })
})
afterEach(() => {
  app?.unmount()
  el.remove()
  vi.clearAllMocks()
})

/** The buttons of a row, by their text. */
const button = (row: number, label: string) => {
  const tr = table('target_bindings').querySelectorAll('tbody tr')[row]
  const found = [...(tr?.querySelectorAll('button') ?? [])].find((b) => b.textContent === label)
  if (!found) throw new Error(`no ${label} in row ${row}`)
  return found
}

describe('M5 WP-4m the lists of a FortiADC target', () => {
  it('has one row per virtual server, each with its own SSL Check', async () => {
    await open([BOUND])
    expect(titles('target_bindings').slice(0, 7)).toEqual([
      '服務',
      'Virtual Server IP',
      'SSL Profile',
      'SNI',
      'VDOM',
      '憑證群組',
      '憑證',
    ])
    expect(table('target_bindings').querySelectorAll('tbody tr')).toHaveLength(2)
    expect(cells('target_bindings', 0)).toMatchObject({
      服務: ['Virtual Server', '(root-vs)'],
      'Virtual Server IP': ['10.16.0.64:443'],
      'SSL Profile': ['Client SSL', 'p1'],
      SNI: ['停用'],
      VDOM: ['root'],
      憑證群組: ['sites'],
      'SSL Check 狀態': ['一致'],
      'SSL Check 位址': ['www.example.com@10.16.0.64:443'],
    })
    expect(cells('target_bindings', 1)).toMatchObject({
      服務: ['Virtual Server', '(vd1-vs)'],
      'Virtual Server IP': ['172.16.0.164:443'],
      'SSL Profile': ['Client SSL', 'p2'],
      SNI: ['啟用'],
      VDOM: ['vd1'],
      'SSL Check 狀態': ['不一致'],
      'SSL Check 位址': ['www.example.com@172.16.0.164:443'],
    })
  })

  it('checks the virtual server of the row, and shows its new state there', async () => {
    await open([BOUND], {}, ADMIN)
    const [first, second] = BOUND.checks ?? []
    checkBinding.mockResolvedValue({
      ...BOUND,
      checks: [first, { ...second, check_state: 'match' }],
    })
    button(1, 'SSL Check').click()
    await settle()
    expect(checkBinding).toHaveBeenCalledWith('b1', 'vd1: vd1-vs')
    expect(cells('target_bindings', 1)['SSL Check 狀態']).toEqual(['一致'])
  })

  it('says in the delete and push dialogs that both virtual servers are affected', async () => {
    await open([BOUND], {}, ADMIN)
    button(1, '刪除').click()
    await settle()
    expect(document.body.textContent).toContain(
      'root-vs (root)、vd1-vs (vd1) 共用設備上的同一張憑證，也共用這個綁定',
    )
    button(0, '立即推送').click()
    await settle()
    expect(document.body.textContent).toContain(
      'root-vs (root)、vd1-vs (vd1) 共用設備上的同一張憑證，會一起換成新憑證',
    )
  })

  it('has them beside the service for an account that arranged the list before', async () => {
    const stored = {
      columns: ['service', 'certificate', 'check_state', 'confirm', 'observed', 'actions'].map(
        (key) => ({ key, visible: key !== 'confirm', export: null }),
      ),
      widths: { certificate: 260 },
    }
    await open([BOUND], { target_bindings: stored })
    expect(titles('target_bindings').slice(0, 8)).toEqual([
      '服務',
      'Virtual Server IP',
      'SSL Profile',
      'SNI',
      'VDOM',
      '憑證群組',
      '憑證',
      'SSL Check 狀態',
    ])
    expect(titles('target_bindings')).not.toContain('SSL Check 位址')
  })

  it('names the address checked when it is not the virtual server’s (WP-4k)', async () => {
    const [first, second] = BOUND.checks ?? []
    const wrong = { ...second, confirm: 'www.example.com@10.16.0.64:443' }
    const checks = [first, wrong] as Binding['checks']
    await open([{ ...BOUND, checks }])
    expect(cells('target_bindings', 0)['SSL Check 狀態']).toEqual(['一致'])
    expect(cells('target_bindings', 1)['SSL Check 狀態']).toEqual([
      '不一致檢查的位址：www.example.com@10.16.0.64:443',
    ])
  })

  it('names the group and says why when no virtual server is known', async () => {
    const unread = { ...BOUND, checks: [], usage: null }
    const unused = { ...BOUND, id: 'b2', usage: { used_by: [], read_at: READ_AT } }
    const management = { ...BOUND, id: 'b3', service: 'management', scope: {}, usage: null }
    await open([unread, unused, management])
    const place = ['Virtual Server', '(憑證群組名稱: sites)']
    expect(cells('target_bindings', 0).服務).toEqual([...place, '讀取設備後顯示'])
    expect(cells('target_bindings', 1).服務).toEqual([...place, '沒有被任何 Virtual Server 使用'])
    expect(cells('target_bindings', 2)).toMatchObject({
      服務: ['管理介面'],
      'Virtual Server IP': ['—'],
      SNI: ['—'],
    })
  })

  it('has one row for a real server SSL profile and for the DNS setting (M5 WP-4n)', async () => {
    const plain = { ...BOUND, checks: [], check_state: 'not_set', usage: null } as Binding
    const scope = { vdom: 'vd1', profile: 'backend' }
    const usage = { used_by: ['vd1: a-vs', 'vd1: b-vs'], read_at: READ_AT }
    const used: Binding = { ...plain, service: 'server_ssl', scope, usage }
    const unused: Binding = { ...used, id: 'b2', usage: { used_by: [], read_at: READ_AT } }
    const unread: Binding = { ...used, id: 'b3', usage: null }
    const dns: Binding = { ...plain, id: 'b4', service: 'dns_tls', scope: { vdom: 'vd1' } }
    await open([used, unused, unread, dns])
    expect(cells('target_bindings', 0)).toMatchObject({
      服務: ['Real Server SSL', '(a-vs)', '(b-vs)'],
      'SSL Profile': ['Server SSL', 'backend'],
      VDOM: ['vd1'],
      憑證群組: ['—'],
      'SSL Check 狀態': ['不適用'],
      'SSL Check 位址': ['—'],
    })
    expect(cells('target_bindings', 1).服務).toEqual([
      'Real Server SSL',
      '沒有找到使用它的 Virtual Server',
    ])
    expect(cells('target_bindings', 2).服務).toEqual(['Real Server SSL', '讀取設備後顯示'])
    expect(cells('target_bindings', 3)).toMatchObject({
      服務: ['DNS over TLS/HTTPS'],
      'SSL Profile': ['—'],
      VDOM: ['vd1'],
      'SSL Check 狀態': ['未設定'],
    })
  })

  it('lists the virtual servers on the device with their address and SNI setting', async () => {
    await open([BOUND])
    const key = 'target_inventory_servers'
    expect(titles(key)).toEqual([
      'Virtual Server',
      'Virtual Server IP',
      'SSL Profile',
      'SNI',
      'VDOM',
      '憑證群組',
      '成員編號',
      '使用中憑證',
      '狀態',
    ])
    expect(cells(key, 1)).toMatchObject({
      'Virtual Server': ['vd1-vs'],
      'Virtual Server IP': ['172.16.0.164:443'],
      'SSL Profile': ['Client SSL', 'p2'],
      SNI: ['啟用'],
      VDOM: ['vd1'],
    })
  })

  it('lists the DNS setting and the real server SSL profiles on the device', async () => {
    const option = (scope: object, details: object, used_by: string[] = []) => ({
      scope,
      details,
      used_by,
      unsupported: null,
    })
    const read = (dns: object, vdom: string) => ({
      read_at: READ_AT,
      certificates: [
        { object_name: 'dot-1', certificate_id: 'c', certificate_name: 'dot', version_no: 2 },
      ],
      inventory: {
        truncated: false,
        objects: [],
        scopes: {
          cert_group: [],
          server_ssl: [
            option({ vdom, profile: 'backend' }, { certificate: 'by-hand' }, [`${vdom}: a-vs`]),
            option({ vdom, profile: 'spare' }, {}),
          ],
          dns_tls: [option({ vdom }, dns)],
        },
      },
    })
    const key = 'target_inventory_direct'
    const bound = { ...BOUND, service: 'server_ssl', scope: { vdom: 'vd1', profile: 'backend' } }
    inventory.mockResolvedValue(read({ certificate: 'dot-1', dot: '853' }, 'vd1'))
    await open([bound])
    expect(titles(key)).toEqual(['服務', '使用狀況', 'VDOM', '使用中憑證', '狀態'])
    expect(cells(key, 0)).toEqual({
      服務: ['DNS over TLS/HTTPS'],
      使用狀況: ['DNS over TLS：埠 853', 'DNS over HTTPS：未開啟'],
      VDOM: ['vd1'],
      使用中憑證: ['dot（第 2 版）', 'dot-1'],
      狀態: ['可以綁定'],
    })
    expect(cells(key, 1)).toEqual({
      服務: ['Real Server SSL', 'backend'],
      使用狀況: ['a-vs (vd1)'],
      VDOM: ['vd1'],
      使用中憑證: ['by-hand'],
      狀態: ['已綁定'],
    })
    expect(cells(key, 2)).toMatchObject({
      使用狀況: ['沒有找到使用它的 Virtual Server'],
      使用中憑證: ['—'],
      狀態: ['可以綁定'],
    })

    // Both services off, on a unit without virtual domains.
    app?.unmount()
    el.remove()
    inventory.mockResolvedValue(read({}, 'root'))
    await open([])
    expect(titles(key)).toEqual(['服務', '使用狀況', '使用中憑證', '狀態'])
    expect(cells(key, 0).狀態).toEqual(['要先在設備開啟'])
  })

  it('says below the badge why nothing answered, where it is not cut (M5 WP-4q)', async () => {
    const [first, second] = BOUND.checks ?? []
    const silent = { ...second, check_state: 'unreachable', check_result: 'some_reason' }
    await open([{ ...BOUND, checks: [first, silent] as Binding['checks'] }])
    const td = table('target_bindings').querySelectorAll('tbody tr')[1]
    expect(td?.querySelector('.crx-status')?.textContent).toBe('連不到')
    expect(cells('target_bindings', 1)['SSL Check 狀態']).toEqual(['連不到some_reason'])
  })
})
