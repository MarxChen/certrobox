import { describe, expect, it } from 'vitest'
import { createApp, h, type Component } from 'vue'

import KpiTile from './KpiTile.vue'
import StatusBadge from './StatusBadge.vue'
import { STATUS_LEVELS } from './status'

function render(component: Component, props: Record<string, unknown>): HTMLElement {
  const el = document.createElement('div')
  createApp({ render: () => h(component, props) }).mount(el)
  return el
}

describe('StatusBadge', () => {
  it.each(STATUS_LEVELS)('renders the %s class with its text', (status) => {
    const badge = render(StatusBadge, { status, label: 'label' }).querySelector('.crx-status')
    expect(badge?.classList.contains(`crx-status--${status}`)).toBe(true)
    expect(badge?.textContent).toBe('label')
  })

  it('reads "status · value" when a value is given', () => {
    const el = render(StatusBadge, { status: 'urgent', label: '緊急', value: '5 天' })
    expect(el.textContent).toBe('緊急 · 5 天')
  })
})

describe('KpiTile', () => {
  it('shows label, value, meta and the warning tone', () => {
    const el = render(KpiTile, {
      label: '即將到期',
      caption: 'EXPIRING ≤ 30 DAYS',
      value: 12,
      meta: '依客戶門檻',
      tone: 'soon',
    })
    expect(el.querySelector('.crx-glass.crx-kpi')).not.toBeNull()
    expect(el.textContent).toContain('EXPIRING ≤ 30 DAYS')
    const value = el.querySelector('.crx-kpi__value')
    expect(value?.textContent?.trim()).toBe('12')
    expect(value?.classList.contains('crx-kpi__value--soon')).toBe(true)
    expect(el.querySelector('.crx-kpi__meta')?.textContent?.trim()).toBe('依客戶門檻')
  })

  it('has no tone class by default', () => {
    const el = render(KpiTile, { label: 'API', value: 'OK' })
    expect(el.querySelector('.crx-kpi__value')?.className).toBe('crx-kpi__value')
  })
})
