/** M5 WP-4m (S-7): a push that only some virtual servers confirmed names the others. */

import { NMessageProvider } from 'naive-ui'
import { createPinia, setActivePinia } from 'pinia'
import { afterEach, expect, it, vi } from 'vitest'
import { createApp, h, nextTick, type App as VueApp } from 'vue'
import { createMemoryHistory, createRouter } from 'vue-router'

import type { Me } from '@/api/auth'
import { i18n } from '@/i18n'
import { useAuthStore } from '@/stores/auth'

const { get } = vi.hoisted(() => ({ get: vi.fn() }))
vi.mock('@/api/pushJobs', () => ({ pushApi: { get } }))

const { default: PushJobDetailView } = await import('./PushJobDetailView.vue')

const seen = (server: string, before: string, after: string) => ({
  server,
  gone: false,
  precheck: { verdict: before },
  postcheck: { verdict: after },
})
const JOB = {
  id: 'j1',
  job_type: 'push',
  status: 'done',
  outcome: 'partly_confirmed',
  code: null,
  trigger: 'manual',
  attempt: 1,
  target_id: 't1',
  target_name: 'FADC-804',
  target_kind: 'fortiadc',
  service: 'cert_group',
  scope: { group: 'sites', member: 1, vdom: 'global' },
  certificate_id: 'c1',
  certificate_name: 'www.example.com',
  version_no: null,
  created_at: '2026-12-26T12:00:00Z',
  steps: [],
  result: {
    warnings: ['confirm_server_unreachable', 'chain_incomplete'],
    servers: [
      seen('root: ok-vs', 'mismatch', 'match'),
      seen('vd1: stuck-vs', 'mismatch', 'mismatch'),
      seen('vd1: silent-vs', 'unreachable', 'unreachable'),
    ],
  },
}

let app: VueApp | null = null
let el: HTMLElement

async function open(job: unknown): Promise<string> {
  get.mockResolvedValue(job)
  const pinia = createPinia()
  setActivePinia(pinia)
  useAuthStore().me = { roles: [] } as unknown as Me
  const page = { render: () => null }
  const router = createRouter({
    history: createMemoryHistory(),
    routes: [
      { path: '/', component: page },
      { path: '/targets/:id', name: 'target-detail', component: page },
      { path: '/certificates/:id', name: 'certificate-detail', component: page },
    ],
  })
  el = document.createElement('div')
  document.body.append(el)
  app = createApp({ render: () => h(NMessageProvider, () => h(PushJobDetailView, { id: 'j1' })) })
  app.use(pinia).use(i18n).use(router).mount(el)
  for (let i = 0; i < 12; i++) {
    await Promise.resolve()
    await nextTick()
  }
  return el.textContent ?? ''
}
afterEach(() => {
  app?.unmount()
  el.remove()
})

it('names the virtual servers without the new certificate, and those it could not reach', async () => {
  const text = await open(JOB)
  expect(text).toContain('部分成功')
  expect(text).toContain('有 Virtual Server 沒有換成功')
  expect(text).toContain('stuck-vs (vd1) 出示的不是新憑證，或推送後連不到')
  expect(text).toContain('silent-vs (vd1)：連不到 SSL Check 位址，沒有確認到憑證、設備送出的憑證鏈不完整')
})

it('shows a forced push, its unpassed SSL Check and what the device said (M5 WP-4t)', async () => {
  const text = await open({
    ...JOB,
    outcome: 'written_unconfirmed',
    force: true,
    steps: [
      {
        name: 'precheck',
        started_at: '2026-12-26T12:00:00Z',
        finished_at: '2026-12-26T12:00:01Z',
        ok: true,
        code: 'confirm_wrong_address',
      },
    ],
    result: {
      warnings: ['forced_check_failed'],
      previous: { object_name: 'old-cert', fingerprint: 'aa'.repeat(32), details: {} },
      current: { object_name: 'new-cert', fingerprint: null, details: { serial: '0a1b' } },
    },
  })
  expect(text).toContain('強制推送:是')
  expect(text).toContain('強制推送，SSL Check 沒有通過')
  expect(text).toContain('（沒有因此停止推送）')
  expect(text).toContain('設備上的憑證（推送前）:old-cert SHA-256AA:AA:')
  expect(text).toContain('設備上的憑證（推送後）:new-cert 序號0A:1B')
})

it('shows a shared certificate the SSL Check did not decide on (M5 WP-4u)', async () => {
  const wrong = {
    step: 'precheck',
    started_at: '2026-12-26T12:00:00Z',
    finished_at: '2026-12-26T12:00:01Z',
    ok: false,
    code: 'confirm_wrong_address',
  }
  const shared = {
    ...JOB,
    outcome: 'written_unconfirmed',
    force: false,
    result: { ...JOB.result, warnings: ['shared_check_failed'] },
  }
  const text = await open({
    ...shared,
    steps: [wrong, { ...wrong, step: 'upload', ok: true, code: null }],
  })
  expect(text).toContain('stuck-vs (vd1)：SSL Check 沒有確認到新憑證')
  expect(text).toContain('不是這個服務在設備上的位址（沒有因此停止推送）')
  app?.unmount()
  el.remove()
  // One that ended there was stopped by it.
  expect(await open({ ...shared, steps: [wrong] })).not.toContain('沒有因此停止推送')
})

it('has no such notice on another result', async () => {
  expect(await open({ ...JOB, force: false })).toContain('強制推送:否')
  app?.unmount()
  el.remove()
  expect(await open({ ...JOB, outcome: 'success' })).not.toContain('有 Virtual Server 沒有換成功')
})
