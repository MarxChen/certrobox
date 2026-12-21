import { CircleCheck } from '@vicons/tabler'
import { describe, expect, it } from 'vitest'
import { createApp, h, type Component } from 'vue'

import KpiTile from './KpiTile.vue'
import StatusBadge from './StatusBadge.vue'
import { STATUS_ICONS, STATUS_LEVELS } from './status'

function render(component: Component, props: Record<string, unknown>): HTMLElement {
  const el = document.createElement('div')
  createApp({ render: () => h(component, props) }).mount(el)
  return el
}

describe('StatusBadge', () => {
  it.each(STATUS_LEVELS)('renders the %s class with its icon and text', (status) => {
    const badge = render(StatusBadge, { status, label: 'label' }).querySelector('.crx-status')
    expect(badge?.classList.contains(`crx-status--${status}`)).toBe(true)
    expect(badge?.textContent).toBe('label')
    // Icon + color + text: the icon is decorative, the text carries the meaning.
    const icon = badge?.querySelector('.crx-status__icon')
    expect(icon?.querySelector('svg')).not.toBeNull()
    expect(icon?.getAttribute('aria-hidden')).toBe('true')
  })

  it('gives every level its own icon', () => {
    expect(new Set(STATUS_LEVELS.map((level) => STATUS_ICONS[level])).size).toBe(
      STATUS_LEVELS.length,
    )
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
      meta: '依組織門檻',
      tone: 'soon',
    })
    const tile = el.querySelector('.crx-card.crx-kpi')
    expect(tile).not.toBeNull()
    expect(el.textContent).toContain('EXPIRING ≤ 30 DAYS')
    expect(el.querySelector('.crx-kpi__value')?.textContent?.trim()).toBe('12')
    // The tone colors the icon and the number through the tile's class (components.css).
    expect(tile?.classList.contains('crx-kpi--soon')).toBe(true)
    expect(el.querySelector('.crx-kpi__meta')?.textContent?.trim()).toBe('依組織門檻')
  })

  it('has no tone class and no icon by default', () => {
    const el = render(KpiTile, { label: 'API', value: 'OK' })
    expect(el.querySelector('.crx-kpi')?.className).not.toMatch(/crx-kpi--/)
    expect(el.querySelector('.crx-kpi__icon')).toBeNull()
  })

  it('shows the icon in a round chip, hidden from screen readers', () => {
    const el = render(KpiTile, { label: 'API', value: 'OK', icon: CircleCheck })
    const icon = el.querySelector('.crx-kpi__icon')
    expect(icon?.querySelector('svg')).not.toBeNull()
    expect(icon?.getAttribute('aria-hidden')).toBe('true')
  })
})
