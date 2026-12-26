/**
 * M5 WP-4l: what the lists of a FortiADC target show, read from the mounted page, also for an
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

const { bindings, get, inventory } = vi.hoisted(() => ({
  bindings: vi.fn(),
  get: vi.fn(),
  inventory: vi.fn(),
}))
vi.mock('@/api/targets', () => ({
  targetsApi: {
    bindings,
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
const BOUND = {
  id: 'b1',
  target_id: 't1',
  target_name: 'FADC-804',
  service: 'cert_group',
  scope: SHARED,
  certificate_id: 'c1',
  certificate_name: 'www.example.com',
  confirm: '172.16.0.164:443',
  check_state: 'not_checked',
  usage: {
    used_by: USED_BY,
    read_at: READ_AT,
    addresses: ['10.16.0.64:443', '172.16.0.164:443'],
    client_sni: [false, true],
  },
} as unknown as Binding

let app: VueApp | null = null
let el: HTMLElement

async function open(rows: Binding[], tables: Record<string, TableLayout> = {}): Promise<void> {
  bindings.mockResolvedValue(rows)
  const pinia = createPinia()
  setActivePinia(pinia)
  const preferences = { theme: 'light', table_density: 'compact', tables }
  useAuthStore().me = { roles: [], preferences } as unknown as Me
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
  for (let i = 0; i < 12; i++) {
    await Promise.resolve()
    await nextTick()
  }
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
  get.mockResolvedValue({ id: 't1', name: 'FADC-804', kind: 'fortiadc', params: {} })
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

describe('M5 WP-4l the lists of a FortiADC target', () => {
  it('shows a binding by its virtual servers, a line each in every column of theirs', async () => {
    await open([BOUND])
    expect(titles('target_bindings').slice(0, 6)).toEqual([
      '服務',
      'Virtual Server IP',
      'SNI',
      'VDOM',
      '憑證群組',
      '憑證',
    ])
    expect(cells('target_bindings')).toMatchObject({
      服務: ['Virtual Server（root-vs）', 'Virtual Server（vd1-vs）'],
      'Virtual Server IP': ['10.16.0.64:443', '172.16.0.164:443'],
      SNI: ['停用', '啟用'],
      VDOM: ['root', 'vd1'],
      憑證群組: ['sites'],
    })
  })

  it('has them beside the service for an account that arranged the list before', async () => {
    const stored = {
      columns: ['service', 'certificate', 'check_state', 'confirm', 'observed', 'actions'].map(
        (key) => ({ key, visible: key !== 'confirm', export: null }),
      ),
      widths: { certificate: 260 },
    }
    await open([BOUND], { target_bindings: stored })
    expect(titles('target_bindings').slice(0, 7)).toEqual([
      '服務',
      'Virtual Server IP',
      'SNI',
      'VDOM',
      '憑證群組',
      '憑證',
      'SSL Check 狀態',
    ])
    expect(titles('target_bindings')).not.toContain('SSL Check 位址')
  })

  it('names the group and says why when no virtual server is known', async () => {
    const unread = { ...BOUND, usage: null }
    const unused = { ...BOUND, id: 'b2', usage: { used_by: [], read_at: READ_AT } }
    const management = { ...BOUND, id: 'b3', service: 'management', scope: {}, usage: null }
    await open([unread, unused, management])
    const place = 'Virtual Server（憑證群組名稱: sites）'
    expect(cells('target_bindings', 0).服務).toEqual([place, '讀取設備後顯示'])
    expect(cells('target_bindings', 1).服務).toEqual([place, '沒有被任何 Virtual Server 使用'])
    expect(cells('target_bindings', 2)).toMatchObject({
      服務: ['管理介面'],
      'Virtual Server IP': ['—'],
      SNI: ['—'],
    })
  })

  it('lists the virtual servers on the device with their address and SNI setting', async () => {
    await open([BOUND])
    const key = 'target_inventory_servers'
    expect(titles(key)).toEqual([
      'Virtual Server',
      'Virtual Server IP',
      'Client SSL Profile',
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
      'Client SSL Profile': ['p2'],
      SNI: ['啟用'],
      VDOM: ['vd1'],
    })
  })
})
