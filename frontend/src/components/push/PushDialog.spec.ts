/** M5 WP-4t: the "force push" switch of the push dialog. */

import { createPinia } from 'pinia'
import { afterEach, beforeEach, expect, it, vi } from 'vitest'
import { createApp, h, nextTick, ref, type App as VueApp, type FunctionalComponent } from 'vue'
import { createMemoryHistory, createRouter } from 'vue-router'

import type { PushBinding } from '@/api/pushJobs'
import { i18n } from '@/i18n'

vi.mock('naive-ui', async (original) => {
  const { h } = await import('vue')
  // Shown in place, not teleported.
  const NModal: FunctionalComponent<{ show?: boolean }> = (props, { slots }) =>
    props.show ? h('div', slots.default?.()) : null
  NModal.props = ['show']
  NModal.inheritAttrs = false
  return { ...(await original<typeof import('naive-ui')>()), NModal }
})
const { push } = vi.hoisted(() => ({ push: vi.fn() }))
vi.mock('@/api/pushJobs', () => ({ pushApi: { push } }))
vi.mock('@/api/certificates', () => ({
  certificatesApi: {
    versions: () =>
      Promise.resolve([
        { id: 'v1', version_no: 1, is_current: true, not_after: '2027-02-02T00:00:00Z' },
      ]),
  },
}))

const { default: PushDialog } = await import('./PushDialog.vue')

const binding = (service: string, servers: string[]): PushBinding =>
  ({
    id: 'b1',
    target_name: 'FADC-804',
    target_kind: 'fortiadc',
    service,
    scope: {},
    usage: { used_by: servers },
    certificate_id: 'c1',
    certificate_name: 'www.example.com',
  }) as unknown as PushBinding

let app: VueApp | null = null
let el: HTMLElement
const show = ref(false)

async function settle(): Promise<void> {
  for (let i = 0; i < 12; i++) {
    await Promise.resolve()
    await nextTick()
  }
}

async function open(service: string, servers: string[] = []): Promise<void> {
  const page = { render: () => null }
  const router = createRouter({
    history: createMemoryHistory(),
    routes: [
      { path: '/', component: page },
      { path: '/push/jobs/:id', name: 'push-job-detail', component: page },
    ],
  })
  el = document.createElement('div')
  document.body.append(el)
  app = createApp({
    render: () =>
      h(PushDialog, {
        binding: binding(service, servers),
        show: show.value,
        'onUpdate:show': (value: boolean) => (show.value = value),
      }),
  })
  app.use(createPinia()).use(i18n).use(router).mount(el)
  show.value = true
  await settle()
}

const forceSwitch = () => el.querySelector<HTMLElement>('[role="switch"][aria-label="強制推送"]')

async function submit(): Promise<void> {
  el.querySelector('form')?.dispatchEvent(new Event('submit'))
  await settle()
}

beforeEach(() => {
  show.value = false
  push.mockReset().mockResolvedValue({ id: 'j1' })
})
afterEach(() => {
  app?.unmount()
  el.remove()
})

it('is off unless a person turns it on, and off again the next time', async () => {
  await open('cert_group')
  expect(el.textContent).toContain('SSL Check 照樣執行並顯示結果')
  expect(el.textContent).not.toContain('改以推送後從設備讀回的憑證為準')
  await submit()
  expect(push).toHaveBeenLastCalledWith('b1', expect.objectContaining({ force: false }))

  show.value = true
  await settle()
  forceSwitch()?.click()
  await settle()
  expect(el.textContent).toContain('改以推送後從設備讀回的憑證為準')
  await submit()
  expect(push).toHaveBeenLastCalledWith('b1', expect.objectContaining({ force: true }))

  show.value = true
  await settle()
  expect(forceSwitch()?.getAttribute('aria-checked')).toBe('false')
})

it('is not needed for a certificate several virtual servers share (M5 WP-4u)', async () => {
  await open('cert_group', ['vd1: www-vs', 'vd1: www-vs-166'])
  expect(el.textContent).toContain('共用憑證的 Virtual Server：')
  expect([...el.querySelectorAll('li')].map((item) => item.textContent?.trim())).toEqual([
    'www-vs (vd1)',
    'www-vs-166 (vd1)',
  ])
  expect(el.textContent).toContain('「強制推送」每個 Virtual Server 的 SSL Check 需獨立設定')
  expect(forceSwitch()).toBeNull()
  await submit()
  expect(push).toHaveBeenLastCalledWith('b1', expect.objectContaining({ force: false }))
})

it('is offered for a certificate of one virtual server', async () => {
  await open('cert_group', ['vd1: www-vs'])
  expect(forceSwitch()).not.toBeNull()
})

it('is not offered for the management interface', async () => {
  await open('management')
  expect(forceSwitch()).toBeNull()
  await submit()
  expect(push).toHaveBeenLastCalledWith('b1', expect.objectContaining({ force: false }))
})
