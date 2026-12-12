// @vitest-environment node
/**
 * Breadcrumb pills (DS v2, docs/ui/components/Breadcrumb.md): the component uses the global
 * .crx-crumbs classes, whose rules come from components.css; neutral, accent and ink colors
 * only, text at least 4.5:1 and the chevron at least 3:1 on both themes. Colors are read from
 * the sources, so this checks what they actually use. The mounted structure (levels, links,
 * aria-current) is checked in views/pages.spec.ts.
 */
import { readFileSync } from 'node:fs'

import { describe, expect, it } from 'vitest'

import { THEMES, themeTokens, type ThemeName } from '@/theme/tokens'

const stripComments = (text: string): string => text.replace(/\/\*[\s\S]*?\*\//g, '')

const SOURCE = stripComments(
  readFileSync(new URL('./AppBreadcrumb.vue', import.meta.url), 'utf8'),
)
const COMPONENTS = stripComments(
  readFileSync(new URL('../styles/components.css', import.meta.url), 'utf8'),
)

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

/** Body of the (first) rule whose selector list is exactly `selector`. */
function rule(css: string, selector: string): string {
  const escaped = selector.replace(/[.*+?^${}()|[\]\\]/g, '\\$&').replace(/\s+/g, '\\s*')
  const match = new RegExp(`(?:^|[}>])\\s*${escaped}\\s*\\{([^}]*)\\}`).exec(css)
  expect(match, selector).not.toBeNull()
  return match?.[1] ?? ''
}

/** Declared value of a property in a rule body. */
function value(body: string, property: string): string {
  const match = new RegExp(`(?:^|[;\\s])${property}:\\s*([^;]+);`).exec(body)
  expect(match, property).not.toBeNull()
  return (match?.[1] ?? '').replace(/\s+/g, ' ').trim()
}

function expectContrast(theme: ThemeName, what: string, a: string, b: string, min: number): void {
  const ratio = contrast(token(theme, a), token(theme, b))
  expect(ratio, `${theme} ${what}: ${a} on ${b} = ${ratio.toFixed(2)}`).toBeGreaterThanOrEqual(min)
}

describe('breadcrumb markup', () => {
  it('uses the DS v2 pill classes', () => {
    expect(SOURCE).toMatch(/class="crumbs__list crx-crumbs"/)
    expect(SOURCE).toMatch(/class="crumbs__block crumbs__block--link crx-crumbs__item"/)
    expect(SOURCE).toMatch(/class="crumbs__block crx-crumbs__item"/)
    expect(SOURCE).toMatch(/'crumbs__block--current crx-crumbs__item--current'/)
  })

  it('separates levels with a chevron icon hidden from screen readers, not text', () => {
    expect(SOURCE).toMatch(/import \{ ChevronRight \} from '@vicons\/tabler'/)
    expect(SOURCE).toMatch(/class="crumbs__sep crx-crumbs__sep"[\s\S]*?aria-hidden="true"/)
    expect(SOURCE).not.toContain('›</')
    // The v1 arrow blocks are gone.
    expect(SOURCE).not.toMatch(/clip-path|crumb-border|--crumbs-/)
  })

  it('uses no status colors', () => {
    expect(SOURCE).not.toMatch(/status-/)
    const crumbRules = COMPONENTS.match(/[^}]*crx-crumbs[^{]*\{[^}]*\}/g) ?? []
    expect(crumbRules.length).toBeGreaterThan(0)
    for (const body of crumbRules) expect(body).not.toMatch(/status-/)
  })
})

describe('breadcrumb pills (components.css)', () => {
  const item = rule(COMPONENTS, '.crx-crumbs__item')

  it('are 28px caption-size pills on bg-100 with the card shadow', () => {
    const row = rule(COMPONENTS, '.crx-crumbs')
    expect(value(row, 'font-size')).toBe('var(--type-caption-size)')
    expect(value(row, 'line-height')).toBe('var(--type-caption-line)')
    expect(value(item, 'height')).toBe('28px')
    expect(value(item, 'border-radius')).toBe('var(--radius-pill)')
    expect(value(item, 'background')).toBe('var(--bg-100)')
    expect(value(item, 'box-shadow')).toBe('var(--shadow-card)')
  })

  it('upper levels are ink-muted, accent on hover and focus, with a focus ring', () => {
    expect(value(item, 'color')).toBe('var(--ink-muted)')
    expect(value(rule(COMPONENTS, 'a.crx-crumbs__item:hover, a.crx-crumbs__item:focus-visible'), 'color')).toBe(
      'var(--accent)',
    )
    expect(value(rule(COMPONENTS, 'a.crx-crumbs__item:focus-visible'), 'outline')).toBe(
      '2px solid var(--focus-ring)',
    )
  })

  it('the current level is ink, 600; the chevron is ink-faint', () => {
    const current = rule(COMPONENTS, '.crx-crumbs__item--current')
    expect(value(current, 'color')).toBe('var(--ink)')
    expect(value(current, 'font-weight')).toBe('600')
    expect(value(rule(COMPONENTS, '.crx-crumbs__sep'), 'color')).toBe('var(--ink-faint)')
  })

  it.each(THEMES)('text reaches 4.5:1 on the pill, the chevron 3:1 on the page (%s)', (theme) => {
    expectContrast(theme, 'upper level', 'ink-muted', 'bg-100', 4.5)
    expectContrast(theme, 'upper level, hover / focus', 'accent', 'bg-100', 4.5)
    expectContrast(theme, 'current level', 'ink', 'bg-100', 4.5)
    expectContrast(theme, 'chevron', 'ink-faint', 'bg-000', 3)
  })

  it('the focus ring is never clipped', () => {
    expect(SOURCE).not.toMatch(/overflow:/)
  })
})

describe('breadcrumb on narrow screens', () => {
  const narrow = /@media \(max-width: 640px\) \{([\s\S]*?)\n\}/.exec(SOURCE)?.[1] ?? ''

  it('shows only the last two levels, without a chevron in front of the first one', () => {
    expect(value(rule(narrow, '.crumbs__item:not(:nth-last-child(-n + 2))'), 'display')).toBe('none')
    expect(value(rule(narrow, '.crumbs__item:nth-last-child(2) .crumbs__sep'), 'display')).toBe('none')
  })
})
