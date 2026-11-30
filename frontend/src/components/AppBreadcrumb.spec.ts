// @vitest-environment node
/**
 * Breadcrumb arrow blocks: neutral, accent and primary colors only, text at least 4.5:1 and the
 * outline at least 3:1 on both themes, and an outline exactly 1px wide along every edge. Colors
 * and shapes are read from the component source, so this checks what it actually uses.
 */
import { readFileSync } from 'node:fs'

import { describe, expect, it } from 'vitest'

import { THEMES, sharedTokens, themeTokens, type ThemeName } from '@/theme/tokens'

const SOURCE = readFileSync(new URL('./AppBreadcrumb.vue', import.meta.url), 'utf8').replace(
  /\/\*[\s\S]*?\*\//g,
  '',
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

/** Body of the (first) rule with exactly this selector. */
function rule(selector: string): string {
  const escaped = selector.replace(/[.*+?^${}()|[\]\\]/g, '\\$&')
  const match = new RegExp(`(?:^|[}>])\\s*${escaped}\\s*\\{([^}]*)\\}`).exec(SOURCE)
  expect(match, selector).not.toBeNull()
  return match?.[1] ?? ''
}

/** Declared value of a property (custom properties included) in a rule body. */
function value(body: string, property: string): string {
  const match = new RegExp(`(?:^|[;\\s])${property}:\\s*([^;]+);`).exec(body)
  expect(match, property).not.toBeNull()
  return (match?.[1] ?? '').replace(/\s+/g, ' ').trim()
}

/** Token named by the per-theme `--crumbs-current-…` declarations. */
function currentToken(theme: ThemeName, part: 'fill' | 'outline'): string {
  const declared = value(rule(`[data-theme='${theme}'] .crx-crumbs`), `--crumbs-current-${part}`)
  return /^var\(--([a-z0-9-]+)\)$/.exec(declared)?.[1] ?? declared
}

function expectContrast(theme: ThemeName, what: string, a: string, b: string, min: number): void {
  const ratio = contrast(token(theme, a), token(theme, b))
  expect(ratio, `${theme} ${what}: ${a} on ${b} = ${ratio.toFixed(2)}`).toBeGreaterThanOrEqual(min)
}

describe('breadcrumb colors', () => {
  it('uses the expected tokens per theme', () => {
    // Dark: primary, no visible outline. Light: accent with the outline.
    expect(currentToken('dark', 'fill')).toBe('primary')
    expect(currentToken('dark', 'outline')).toBe('primary')
    expect(currentToken('light', 'fill')).toBe('accent')
    expect(currentToken('light', 'outline')).toBe('crumb-border')
    const block = rule('.crumbs__block')
    expect(value(block, '--crumbs-fill')).toBe('var(--bg-300)')
    expect(value(block, '--crumbs-outline')).toBe('var(--crumb-border)')
    expect(value(block, 'color')).toBe('var(--ink-muted)')
    expect(value(rule('.crumbs__block--current'), 'color')).toBe('var(--on-primary)')
    expect(value(rule('.crumbs__block::before'), 'background')).toBe('var(--crumbs-outline)')
    expect(value(rule('.crumbs__block::after'), 'background')).toBe('var(--crumbs-fill)')
  })

  it('uses no status colors', () => {
    expect(SOURCE).not.toMatch(/--status-|status-/)
  })

  it.each(THEMES)('every text / block pair reaches 4.5:1 (%s)', (theme) => {
    expectContrast(theme, 'current level', 'on-primary', currentToken(theme, 'fill'), 4.5)
    expectContrast(theme, 'upper level', 'ink-muted', 'bg-300', 4.5)
    expectContrast(theme, 'upper level, hover / focus', 'accent', 'bg-300', 4.5)
  })

  it.each(THEMES)('the outline reaches 3:1 against every color next to it (%s)', (theme) => {
    // Inside an upper block, the page around it, and the current block at the end of the row.
    for (const neighbor of ['bg-300', 'bg-000', currentToken(theme, 'fill')]) {
      expectContrast(theme, 'outline', 'crumb-border', neighbor, 3)
    }
  })
})

describe('breadcrumb shape', () => {
  const root = rule('.crumbs')
  const HEIGHT = parseFloat(value(root, '--crumbs-height'))
  const WIDTH = 200

  it('is body text in 28px blocks', () => {
    expect(value(root, 'font-size')).toBe('var(--type-body-size)')
    expect(value(root, 'line-height')).toBe('var(--type-body-line)')
    expect(HEIGHT).toBe(28)
    expect(value(rule('.crumbs__block'), 'height')).toBe('var(--crumbs-height)')
  })

  /** Custom properties an item sees: the row's, its own, then a first block's overrides. */
  function variables(first: boolean): Record<string, string> {
    const bodies = [root, rule('.crumbs__item')]
    if (first) bodies.push(rule('.crumbs__item:first-child'))
    return {
      '--radius-sm': sharedTokens['radius-sm'],
      ...Object.fromEntries(
        bodies.flatMap((body) =>
          [...body.matchAll(/(--crumbs-[a-z-]+):\s*([^;]+);/g)].map((m) => [m[1], m[2]]),
        ),
      ),
    }
  }

  /** A length in px: sums and differences of px, percentages (of `size`) and variables. */
  function px(expression: string, vars: Record<string, string>, size: number): number {
    let text = expression
    while (text.includes('var(')) {
      text = text.replace(/var\((--[a-z-]+)\)/g, (_, name: string) => {
        expect(vars[name], name).toBeDefined()
        return vars[name] ?? ''
      })
    }
    // Only flat sums are used, where the parentheses of nested additions change nothing; a
    // subtracted calc() would not be flat.
    expect(text).not.toMatch(/- calc/)
    const terms = text.replace(/calc\(|\)/g, '').trim().split(/ (?=[+-] )/)
    return terms.reduce((sum, term) => {
      const [, sign, number, unit] = /^([+-] )?(-?[\d.]+)(px|%)?$/.exec(term.trim()) ?? []
      expect(number, `${expression}: ${term}`).toBeDefined()
      const length = unit === '%' ? (parseFloat(number ?? '') / 100) * size : parseFloat(number ?? '')
      return sign === '- ' ? sum - length : sum + length
    }, 0)
  }

  type Point = [number, number]

  /** The polygon of a layer inset by `inset` px, in the block's coordinates. */
  function shape(selector: string, inset: number, first: boolean): Point[] {
    const polygon = /polygon\(([\s\S]*)\)$/.exec(value(rule(selector), 'clip-path'))?.[1] ?? ''
    const vars = variables(first)
    const points = polygon.split(',').map((pair): Point => {
      const at = pair.trim().lastIndexOf(' ')
      const x = pair.trim().slice(0, at)
      const y = pair.trim().slice(at + 1)
      return [
        inset + px(x, vars, WIDTH - 2 * inset),
        inset + px(y, vars, HEIGHT - 2 * inset),
      ]
    })
    expect(points).toHaveLength(6)
    return points
  }

  function distance([x, y]: Point, [x1, y1]: Point, [x2, y2]: Point): number {
    return Math.abs((x2 - x1) * (y1 - y) - (x1 - x) * (y2 - y1)) / Math.hypot(x2 - x1, y2 - y1)
  }

  it.each([
    ['first block', true],
    ['notched block', false],
  ])('the outline is 1px along every edge, arrow and notch included (%s)', (_, first) => {
    expect(value(rule('.crumbs__block::before'), 'inset')).toBe('0')
    expect(value(rule('.crumbs__block::after'), 'inset')).toBe('1px')
    const outer = shape('.crumbs__block::before', 0, first)
    const inner = shape('.crumbs__block::after', 1, first)
    outer.forEach((from, i) => {
      const next = (i + 1) % outer.length
      const to = outer[next] ?? from
      // Both ends of the inner edge, so it is parallel to the outer one as well.
      for (const point of [inner[i] ?? from, inner[next] ?? to]) {
        expect(distance(point, from, to), `edge ${i}`).toBeCloseTo(1, 2)
      }
    })
  })

  it('narrow screens: the first visible block gets the first block shape', () => {
    const custom = (body: string) => [...body.matchAll(/--crumbs-[a-z-]+:[^;]+;/g)].map((m) => m[0])
    const narrow = /\.crumbs__item:nth-last-child\(2\) \{([^}]*)\}/.exec(SOURCE)?.[1] ?? ''
    expect(custom(narrow)).toEqual(custom(rule('.crumbs__item:first-child')))
  })

  it('the focus ring is never clipped or covered', () => {
    // Only the two layers are clipped, never the block (or an ancestor) the outline is on.
    expect(SOURCE.match(/clip-path:/g)).toHaveLength(2)
    expect(SOURCE).not.toMatch(/overflow:/)
    expect(value(rule('.crumbs__block--link:focus-visible'), 'outline')).toBe(
      '2px solid var(--focus-ring)',
    )
    // Above the neighboring blocks, whose inline z-index it has to beat.
    expect(value(rule('.crumbs__item:has(:focus-visible)'), 'z-index')).toBe('100 !important')
  })
})
