import { describe, expect, it } from 'vitest'

import { DARK_GREEN, DARK_ORANGE, DARK_RED, buildThemeOverrides } from './naive'
import { THEMES, themeTokens } from './tokens'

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

  it.each(THEMES)('side menu: the current path is accent in every state (%s)', (theme) => {
    const c = themeTokens[theme]
    const menu = buildThemeOverrides(theme).Menu as Record<string, unknown>
    const popup = (menu.peers as { Dropdown: Record<string, unknown> }).Dropdown
    const path = {
      ...Object.fromEntries(
        ['itemTextColor', 'itemIconColor', 'arrowColor'].flatMap((part) =>
          ['Active', 'ActiveHover', 'ChildActive', 'ChildActiveHover'].map((state) => [
            `${part}${state}`,
            menu[`${part}${state}`],
          ]),
        ),
      ),
      popupActive: popup.optionTextColorActive,
      popupChildActive: popup.optionTextColorChildActive,
    }
    // What the colors are really drawn on: the selected fill, the panel, and the hover fill.
    for (const [name, value] of Object.entries(path)) {
      expect(value, name).toBe(c.accent)
      for (const bg of ['nav-selected-bg', 'bg-100', 'bg-200'] as const) {
        expect(contrast(hex(value, name), c[bg]), `${name} on ${bg}`).toBeGreaterThanOrEqual(4.5)
      }
    }
    for (const key of ['itemColorActive', 'itemColorActiveHover', 'itemColorActiveCollapsed']) {
      expect(menu[key], key).toBe(c['nav-selected-bg'])
    }
    expect(popup.optionColorActive).toBe(c['nav-selected-bg'])
    // Hover on any other item keeps bg-200.
    expect(menu.itemColorHover).toBe(c['bg-200'])
    expect(popup.optionColorHover).toBe(c['bg-200'])
  })

  it('dark green is the GitHub-style green: white text on the fill reaches 4.5:1', () => {
    expect(contrast(DARK_GREEN.text, DARK_GREEN.fill)).toBeGreaterThanOrEqual(4.5)
    // Green text and frames on the dark surfaces reach 3:1.
    expect(contrast(DARK_GREEN.border, themeTokens.dark['bg-100'])).toBeGreaterThanOrEqual(3)
    expect(buildThemeOverrides('dark').common?.successColor).toBe(DARK_GREEN.border)
    expect(buildThemeOverrides('light').common?.successColor).toBe(themeTokens.light['status-valid'])
  })

  it('dark orange and red are the GitHub-style ones and read on the dark surfaces', () => {
    const dark = buildThemeOverrides('dark').common
    expect(dark?.warningColor).toBe(DARK_ORANGE.color)
    expect(dark?.errorColor).toBe(DARK_RED.color)
    for (const color of [DARK_ORANGE.color, DARK_RED.color]) {
      expect(contrast(color, themeTokens.dark['bg-100'])).toBeGreaterThanOrEqual(4.5)
    }
    const light = buildThemeOverrides('light').common
    expect(light?.warningColor).toBe(themeTokens.light['status-urgent'])
    expect(light?.errorColor).toBe(themeTokens.light['status-critical'])
  })

  it('dark tables are framed like the filter fields; light tables keep the hairline', () => {
    const dark = themeTokens.dark
    const table = buildThemeOverrides('dark').DataTable
    expect(table?.borderColor).toBe(dark['input-border'])
    expect(contrast(hex(table?.borderColor, 'border'), hex(table?.tdColor, 'td'))).toBeGreaterThanOrEqual(3)
    expect(buildThemeOverrides('light').DataTable?.borderColor).toBe(themeTokens.light.hairline)
  })
})
