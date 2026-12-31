/** M5 WP-4t: what the pins card says after an automatic update, and when none may happen. */

import { NDialogProvider, NMessageProvider } from 'naive-ui'
import { createPinia, setActivePinia } from 'pinia'
import { afterEach, beforeEach, expect, it, vi } from 'vitest'
import { createApp, h, nextTick, type App as VueApp } from 'vue'

import type { Target } from '@/api/targets'
import { i18n } from '@/i18n'

const { setPins } = vi.hoisted(() => ({ setPins: vi.fn() }))
vi.mock('@/api/targets', () => ({ PINS_MAX: 5, targetsApi: { setPins } }))

const { default: TargetPinsCard } = await import('./TargetPinsCard.vue')

const PIN = 'ab'.repeat(32)
const TARGET = {
  id: 't1',
  locked_at: null,
  tls_pins: [PIN],
  tls_pin_info: [],
  tls_pins_auto_at: null,
  tls_pins_hold: false,
} as unknown as Target

let app: VueApp | null = null
let el: HTMLElement

async function open(overrides: Partial<Target>, canManage = true): Promise<string> {
  const pinia = createPinia()
  setActivePinia(pinia)
  el = document.createElement('div')
  document.body.append(el)
  const card = () => h(TargetPinsCard, { target: { ...TARGET, ...overrides }, canManage })
  app = createApp({
    render: () => h(NMessageProvider, () => h(NDialogProvider, card)),
  })
  app.use(pinia).use(i18n).mount(el)
  await nextTick()
  return el.textContent ?? ''
}

const confirmButton = () =>
  [...el.querySelectorAll('button')].find((b) => b.textContent?.includes('確認目前的指紋'))

beforeEach(() => {
  setPins.mockReset().mockResolvedValue(TARGET)
})
afterEach(() => {
  app?.unmount()
  el.remove()
})

it('says nothing special as long as a person set the pins', async () => {
  const text = await open({})
  expect(text).not.toContain('發現管理介面換了憑證')
  expect(confirmButton()).toBeUndefined()
})

it('asks to check an automatic update; confirming sets the same pins', async () => {
  const text = await open({ tls_pins_auto_at: '2026-12-31T04:00:00Z' })
  expect(text).toContain('發現管理介面換了憑證，已自動改用下面的指紋')
  confirmButton()?.click()
  await nextTick()
  expect(setPins).toHaveBeenCalledWith('t1', [PIN])
})

it('says that jobs do not update the pins after the address changed', async () => {
  expect(await open({ tls_pins_hold: true })).toContain('指紋不會自動更新')
  expect(confirmButton()).toBeDefined()
})

it('offers no confirmation to an account that may not manage targets', async () => {
  expect(await open({ tls_pins_hold: true }, false)).toContain('指紋不會自動更新')
  expect(confirmButton()).toBeUndefined()
})
