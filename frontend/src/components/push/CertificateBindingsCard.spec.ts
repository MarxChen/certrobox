/** M5 WP-4m: the certificate page lists FortiADC bindings by virtual server, like the target page. */

import { NDialogProvider, NMessageProvider } from 'naive-ui'
import { createPinia, setActivePinia } from 'pinia'
import { afterEach, describe, expect, it, vi } from 'vitest'
import { createApp, h, nextTick, type App as VueApp } from 'vue'
import { createMemoryHistory, createRouter } from 'vue-router'

import type { Me } from '@/api/auth'
import { i18n } from '@/i18n'
import { useAuthStore } from '@/stores/auth'

const { certificateBindings } = vi.hoisted(() => ({ certificateBindings: vi.fn() }))
vi.mock('@/api/targets', () => ({ targetsApi: { certificateBindings } }))

const { default: CertificateBindingsCard } = await import('./CertificateBindingsCard.vue')

const PLAIN = {
  id: 'b1',
  target_id: 't1',
  target_name: 'pve249',
  target_kind: 'proxmox',
  service: 'management',
  scope: {},
  confirm: null,
  check_address: '10.16.0.249:8006',
  check_state: 'match',
  current_version_id: null,
}
const SHARED = {
  ...PLAIN,
  id: 'b2',
  target_id: 't2',
  target_name: 'FADC-804',
  target_kind: 'fortiadc',
  service: 'cert_group',
  scope: { group: 'sites', member: 1, vdom: 'global' },
  check_address: null,
  checks: [{ server: 'vd1: www-vs', confirm: 'a.example:443', check_state: 'unreachable' }],
  usage: { used_by: ['root: www-vs', 'vd1: www-vs'], read_at: '', profiles: ['p1', 'p2'] },
}

let app: VueApp | null = null
let el: HTMLElement

async function open(rows: unknown[]): Promise<void> {
  certificateBindings.mockResolvedValue(rows)
  const pinia = createPinia()
  setActivePinia(pinia)
  const preferences = { theme: 'light', table_density: 'compact', tables: {} }
  useAuthStore().me = { roles: [], preferences } as unknown as Me
  const page = { render: () => null }
  const router = createRouter({
    history: createMemoryHistory(),
    routes: [
      { path: '/', component: page },
      { path: '/targets/:id', name: 'target-detail', component: page },
    ],
  })
  el = document.createElement('div')
  document.body.append(el)
  const card = { certificateId: 'c1', certificateName: 'www.example.com', versions: [] }
  app = createApp({
    render: () =>
      h(NMessageProvider, () => h(NDialogProvider, () => h(CertificateBindingsCard, card))),
  })
  app.use(pinia).use(i18n).use(router).mount(el)
  for (let i = 0; i < 12; i++) {
    await Promise.resolve()
    await nextTick()
  }
}
const titles = () => [...el.querySelectorAll('th')].map((th) => th.textContent?.trim())
const column = (title: string) =>
  [...el.querySelectorAll('tbody tr')].map(
    (tr) => tr.querySelectorAll('td')[titles().indexOf(title)],
  )
const cells = (title: string) => column(title).map((td) => td?.textContent)
/** The lines of each cell. */
const lines = (title: string) =>
  column(title).map((td) =>
    [...(td?.querySelectorAll('div[title]') ?? [])].map((div) => div.textContent),
  )

const bold = (title: string) =>
  column(title).flatMap((td) =>
    [...(td?.querySelectorAll<HTMLElement>('div[title]') ?? [])]
      .filter((div) => div.style.fontWeight === '600')
      .map((div) => div.textContent),
  )

afterEach(() => {
  app?.unmount()
  el.remove()
})

describe('M5 WP-4m the bindings of a certificate', () => {
  it('have a row per virtual server with its SSL profile and its own SSL Check', async () => {
    await open([PLAIN, SHARED])
    expect(cells('推送目標')).toEqual(['pve249', 'FADC-804', 'FADC-804'])
    expect(lines('服務')).toEqual([
      ['管理介面'],
      ['Virtual Server', 'www-vs (root)'],
      ['Virtual Server', 'www-vs (vd1)'],
    ])
    expect(lines('SSL Profile')).toEqual([['—'], ['Client SSL', 'p1'], ['Client SSL', 'p2']])
    // WP-4s S-11: the names stand out.
    expect([bold('服務'), bold('SSL Profile')]).toEqual([
      ['www-vs (root)', 'www-vs (vd1)'],
      ['p1', 'p2'],
    ])
    expect(cells('SSL Check 狀態')).toEqual(['一致', '未設定', '連不到'])
    expect(cells('SSL Check 位址')).toEqual(['（留空）10.16.0.249:8006', '未設定', 'a.example:443'])
  })

  it('have no SSL profile column without a virtual server', async () => {
    await open([PLAIN])
    expect(titles()).not.toContain('SSL Profile')
  })
})
