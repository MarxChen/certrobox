import { NMessageProvider } from 'naive-ui'
import { createPinia } from 'pinia'
import { afterEach, describe, expect, it, vi } from 'vitest'
import { createApp, h, nextTick } from 'vue'

import { i18n } from '@/i18n'

import CopyField from './CopyField.vue'

function render(value: string, label: string): HTMLElement {
  const el = document.createElement('div')
  document.body.appendChild(el)
  createApp({ render: () => h(NMessageProvider, null, () => h(CopyField, { value, label })) })
    .use(createPinia())
    .use(i18n)
    .mount(el)
  return el
}

afterEach(() => {
  document.body.innerHTML = ''
  vi.unstubAllGlobals()
})

describe('CopyField', () => {
  it('shows the value read-only, labelled for assistive technology', () => {
    const el = render('https://crx.test/api/auth/sso/oidc/x/callback', 'Redirect URI')
    const input = el.querySelector('input')
    expect(input?.value).toBe('https://crx.test/api/auth/sso/oidc/x/callback')
    expect(input?.readOnly).toBe(true)
    expect(input?.getAttribute('aria-label')).toBe('Redirect URI')
    expect(input?.classList.contains('crx-mono') || !!el.querySelector('.crx-mono')).toBe(true)
    // The copy button is the shared outlined ActionButton.
    const button = el.querySelector('[data-testid="copy-button"]')
    expect(button?.classList.contains('crx-action-button')).toBe(true)
    expect(button?.classList.contains('n-button--ghost')).toBe(true)
  })

  it('copies the value to the clipboard', async () => {
    const writeText = vi.fn(() => Promise.resolve())
    vi.stubGlobal('navigator', { ...navigator, clipboard: { writeText } })
    const el = render('urn:crx:sp', 'Entity ID')
    el.querySelector<HTMLButtonElement>('[data-testid="copy-button"]')?.click()
    await nextTick()
    expect(writeText).toHaveBeenCalledWith('urn:crx:sp')
  })
})
