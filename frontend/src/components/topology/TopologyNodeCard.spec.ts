/** M5 WP-4q: what the card of a FortiADC virtual server says. */

import { createPinia } from 'pinia'
import { afterEach, describe, expect, it, vi } from 'vitest'
import { createApp, h, type App as VueApp } from 'vue'
import { createMemoryHistory, createRouter } from 'vue-router'

import type { TopologyBinding } from '@/api/topology'
import { relationGraph } from '@/composables/topology'
import { i18n } from '@/i18n'

// The handles need the canvas around them.
vi.mock('@xyflow/vue', () => ({
  Handle: { render: () => null },
  Position: { Left: 'left', Right: 'right' },
}))
const { default: TopologyNodeCard } = await import('./TopologyNodeCard.vue')

const READ_AT = new Date(2026, 11, 29, 18, 12).toISOString()
const done = (id: string, outcome: string) => ({
  id,
  status: 'done',
  outcome,
  code: null,
  created_at: READ_AT,
  finished_at: READ_AT,
})
const bound = (id: string, member: number, name: string, more: object) =>
  ({
    id,
    target_id: 't1',
    target_name: 'FADC-804',
    service: 'cert_group',
    scope: { vdom: 'vd1', group: 'sites', member },
    certificate_id: name,
    certificate_name: name,
    confirm: null,
    checked_at: null,
    current_version_id: 'v1',
    ...more,
  }) as unknown as TopologyBinding
const usage = (more: object) => ({
  used_by: ['vd1: www-vs'],
  read_at: READ_AT,
  client_sni: [false],
  ...more,
})
const check = (check_state: string) => [{ server: 'vd1: www-vs', confirm: 'x', check_state }]

let app: VueApp | null = null
let el: HTMLElement

/** The service card of these bindings, as the canvas draws it. */
async function draw(bindings: TopologyBinding[]): Promise<HTMLElement> {
  const targets = [{ id: 't1', name: 'FADC-804', site_id: 's1', locked_at: null }] as never[]
  const graph = relationGraph({ bindings, certificates: [], targets, sites: [] }, 'certificate')
  const cards = graph.nodes.filter((n) => n.kind === 'service')
  expect(cards).toHaveLength(1)
  const page = { render: () => null }
  const router = createRouter({
    history: createMemoryHistory(),
    routes: [
      { path: '/', component: page },
      { path: '/push/:id', name: 'push-job-detail', component: page },
    ],
  })
  await router.push('/')
  el = document.createElement('div')
  app = createApp({ render: () => h(TopologyNodeCard, { node: cards[0], selected: false }) })
  app.use(createPinia()).use(router).use(i18n).mount(el)
  return el
}
const all = (selector: string) =>
  [...el.querySelectorAll(selector)].map((e) => e.textContent?.replace(/\s+/g, ' ').trim())

afterEach(() => app?.unmount())

describe('the card of a FortiADC virtual server', () => {
  it('lists the certificates of a group with several, each with its push and SSL Check', async () => {
    const both = usage({ certificates: 2, client_sni: [true] })
    await draw([
      bound('b1', 1, 'www', {
        usage: { ...both, is_default: true },
        checks: check('match'),
        last_job: done('j1', 'success'),
      }),
      bound('b2', 2, 'api', {
        usage: both,
        checks: check('mismatch'),
        last_job: done('j2', 'rolled_back'),
      }),
    ])
    expect(all('.device')).toEqual(['FADC-804'])
    expect(all('.name .n-tag')).toEqual(['Multi-Cert', 'SNI'])
    expect(el.querySelector('.name')?.textContent).toContain('Virtual Server: www-vs (vd1)')
    expect(all('.extra')).toEqual(['憑證群組：sites'])
    const texts = all('.certificate')
    expect(texts).toHaveLength(2)
    expect(texts[0]).toMatch(/^憑證：www · 預設/)
    expect(texts[0]).toMatch(/SSL Check 一致$/)
    expect(texts[1]).toMatch(/^憑證：api\s?已回滾/)
    expect(texts[1]).toMatch(/SSL Check 不一致$/)
    // The badge is the worst of them, and each push has its own link.
    expect(all('.crx-status')).toEqual(['已回滾'])
    const links = [...el.querySelectorAll('a')].map((a) => a.getAttribute('href'))
    expect(links).toEqual(['/push/j1', '/push/j2'])
    expect(all('.usage')).toEqual(['12/29 18:12 讀取設備'])
  })

  it('says when the SSL Check is what is wrong, not the push (M5 WP-4q2)', async () => {
    const both = { usage: usage({ certificates: 2 }), last_job: done('j1', 'success') }
    await draw([
      bound('b1', 1, 'www', { ...both, checks: check('match') }),
      bound('b2', 2, 'api', { ...both, checks: check('unreachable') }),
    ])
    expect(all('.crx-status')).toEqual(['SSL Check 連不到'])
    expect(el.querySelector('.topology-node--urgent')).not.toBeNull()
    // The certificate's own line still tells how the push went.
    expect(all('.certificate')[1]).toMatch(/^憑證：api\s?成功 · .* · SSL Check 連不到$/)
    app?.unmount()
    const management = {
      service: 'management',
      scope: {},
      check_state: 'mismatch',
      last_job: done('j1', 'success'),
    }
    await draw([bound('b1', 1, 'www', management)])
    expect(all('.crx-status')).toEqual(['SSL Check 不一致'])
  })

  it('has no tag with one certificate, and its title links to the push', async () => {
    const one = { usage: usage({ certificates: 1 }), checks: check('match') }
    await draw([bound('b1', 1, 'www', { ...one, last_job: done('j1', 'success') })])
    expect(all('.n-tag')).toEqual([])
    expect(all('.name a')).toEqual(['Virtual Server: www-vs (vd1)'])
    expect(all('.certificate')).toHaveLength(1)
    expect(all('.certificate a')).toEqual([])
  })

  it('is about its one certificate for every other service', async () => {
    const management = { service: 'management', scope: {}, check_state: 'match', last_job: null }
    await draw([bound('b1', 1, 'www', management)])
    expect(all('.name')).toEqual(['管理介面'])
    expect(all('.certificate')).toEqual([])
    expect(all('.crx-node__meta')).toEqual(['— · SSL Check 一致'])
  })
})
