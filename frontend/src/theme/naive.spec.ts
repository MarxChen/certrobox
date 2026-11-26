import { describe, expect, it } from 'vitest'

import { buildThemeOverrides } from './naive'
import { THEMES } from './tokens'

/** WCAG 2.x contrast ratio of two #rrggbb colors. */
function contrast(a: string, b: string): number {
  const lum = (hex: string): number => {
    const [r = 0, g = 0, b = 0] = [1, 3, 5].map((i) => parseInt(hex.slice(i, i + 2), 16) / 255)
    const lin = (c: number): number => (c <= 0.03928 ? c / 12.92 : ((c + 0.055) / 1.055) ** 2.4)
    return 0.2126 * lin(r) + 0.7152 * lin(g) + 0.0722 * lin(b)
  }
  const [hi, lo] = [lum(a), lum(b)].sort((x, y) => y - x) as [number, number]
  return (hi + 0.05) / (lo + 0.05)
}

/** Narrows an override value (some Naive UI override fields are typed `unknown`) to #rrggbb. */
function hex(value: unknown, name: string): string {
  expect(value, name).toMatch(/^#[0-9a-f]{6}$/i)
  return value as string
}

describe('Naive UI theme overrides', () => {
  it.each(THEMES)('selected states on a primary fill reach 4.5:1 (%s)', (theme) => {
    const o = buildThemeOverrides(theme)
    const primary = o.common?.primaryColor
    const hover = o.common?.primaryColorHover
    const pressed = o.common?.primaryColorPressed

    // [property, text color, fills it is drawn on]
    const pairs: [string, unknown, unknown[]][] = [
      ['Checkbox.checkMarkColor', o.Checkbox?.checkMarkColor, [primary]],
      ['DatePicker.itemTextColorActive', o.DatePicker?.itemTextColorActive, [primary]],
      ['Steps.indicatorTextColorProcess', o.Steps?.indicatorTextColorProcess, [primary]],
      // Checked tags change fill on hover and press.
      ['Tag.textColorChecked', o.Tag?.textColorChecked, [primary, hover, pressed]],
    ]
    // Only the dark theme fills the checked radio button with primary.
    if (theme === 'dark') {
      expect(o.Radio?.buttonColorActive).toBe(primary)
      pairs.push(['Radio.buttonTextColorActive', o.Radio?.buttonTextColorActive, [o.Radio?.buttonColorActive]])
    }

    for (const [name, text, fills] of pairs) {
      for (const fill of fills) {
        const ratio = contrast(hex(text, name), hex(fill, `${name} fill`))
        expect(ratio, `${name} on ${String(fill)}`).toBeGreaterThanOrEqual(4.5)
      }
    }
  })
})
