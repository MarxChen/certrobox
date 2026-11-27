// @vitest-environment node
/**
 * Colors of the breadcrumb's arrow blocks: neutral and accent only, and every text / block pair
 * at least 4.5:1 (WCAG AA for small text) on both themes. The pairs are read from the component
 * source, so this checks the colors it actually uses.
 */
import { readFileSync } from 'node:fs'

import { describe, expect, it } from 'vitest'

import { THEMES, themeTokens, type ThemeName } from '@/theme/tokens'

const SOURCE = readFileSync(new URL('./AppBreadcrumb.vue', import.meta.url), 'utf8')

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

function token(theme: ThemeName, name: string): string {
  const value = (themeTokens[theme] as Record<string, string>)[name]
  expect(value, `${theme} ${name}`).toMatch(/^#[0-9a-f]{6}$/i)
  return value ?? ''
}

/** Token named by the per-theme `--crumbs-current-ink` rule. */
function currentInk(theme: ThemeName): string {
  const rule = new RegExp(
    `\\[data-theme='${theme}'\\] \\.crx-crumbs \\{\\s*--crumbs-current-ink: var\\(--([a-z0-9-]+)\\)`,
  )
  const match = SOURCE.match(rule)
  expect(match, `${theme} current ink rule`).not.toBeNull()
  return match?.[1] ?? ''
}

describe('breadcrumb colors', () => {
  it('uses the expected tokens per theme (bg-000 on dark, on-primary on light)', () => {
    expect(currentInk('dark')).toBe('bg-000')
    expect(currentInk('light')).toBe('on-primary')
    expect(SOURCE).toMatch(/\.crumbs__block--current::before \{\s*background: var\(--accent\)/)
    expect(SOURCE).toMatch(/\.crumbs__block::before \{[^}]*background: var\(--bg-300\)/)
    expect(SOURCE).toMatch(/\.crumbs__block \{[^}]*color: var\(--ink-muted\)/)
  })

  it('uses neutral and accent colors only (no status colors)', () => {
    expect(SOURCE).not.toMatch(/--status-|status-/)
  })

  it.each(THEMES)('every text / block pair reaches 4.5:1 (%s)', (theme) => {
    const pairs: [string, string, string][] = [
      ['current level', currentInk(theme), 'accent'],
      ['upper level', 'ink-muted', 'bg-300'],
      ['upper level, hover / focus', 'accent', 'bg-300'],
    ]
    for (const [what, ink, block] of pairs) {
      const ratio = contrast(token(theme, ink), token(theme, block))
      expect(ratio, `${theme} ${what}: ${ink} on ${block} = ${ratio.toFixed(2)}`).toBeGreaterThanOrEqual(
        4.5,
      )
    }
  })
})
