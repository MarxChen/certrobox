// @vitest-environment node
import { readFileSync } from 'node:fs'

import { describe, expect, it } from 'vitest'

import { build, OUTPUTS } from './gen-tokens.ts'
import { generate, type TokensJson } from './tokens/generate.ts'

describe('design tokens', () => {
  it('committed files match docs/ui (run `npm run tokens`)', () => {
    const result = build()
    for (const key of Object.keys(OUTPUTS) as (keyof typeof OUTPUTS)[]) {
      expect(readFileSync(OUTPUTS[key], 'utf8'), key).toBe(result[key])
    }
  })

  it('emits both themes and shared values', () => {
    const { tokensCss } = build()
    expect(tokensCss).toContain('[data-theme="dark"] {\n  color-scheme: dark;\n  --bg-000: #05040d;')
    expect(tokensCss).toContain('[data-theme="light"] {\n  color-scheme: light;\n  --bg-000: #f6f4fb;')
    expect(tokensCss).toMatch(/:root \{[^}]*--row-compact: 32px;[^}]*--wordmark-x: #b034cc;/)
    expect(tokensCss).toContain('.crx-type-kpi {')
  })

  describe('accessibility rules', () => {
    const json = JSON.parse(
      readFileSync(new URL('../../docs/ui/tokens.json', import.meta.url), 'utf8'),
    ) as TokensJson

    function color(name: string, theme: 'dark' | 'light'): string {
      const token = json.color.tokens.find((t) => t.name === name)
      if (!token) throw new Error(`missing token ${name}`)
      return typeof token.value === 'string' ? token.value : token.value[theme]
    }

    /** WCAG 2.x contrast ratio of two #rrggbb colors. */
    function contrast(a: string, b: string): number {
      const lum = (hex: string): number => {
        const [r, g, b] = [1, 3, 5].map((i) => parseInt(hex.slice(i, i + 2), 16) / 255)
        const lin = (c: number): number => (c <= 0.03928 ? c / 12.92 : ((c + 0.055) / 1.055) ** 2.4)
        return 0.2126 * lin(r) + 0.7152 * lin(g) + 0.0722 * lin(b)
      }
      const [hi, lo] = [lum(a), lum(b)].sort((x, y) => y - x) as [number, number]
      return (hi + 0.05) / (lo + 0.05)
    }

    function px(style: string, key: 'fontSize' | 'lineHeight'): number {
      const found = json.type.groups.flatMap((g) => g.styles).find((s) => s.name === style)
      if (!found) throw new Error(`missing type style ${style}`)
      return parseInt(found[key], 10)
    }

    it.each(['dark', 'light'] as const)('input borders reach 3:1 on every surface (%s)', (theme) => {
      for (const border of ['input-border', 'input-border-hover']) {
        for (const bg of ['bg-000', 'bg-100', 'bg-200']) {
          expect(contrast(color(border, theme), color(bg, theme)), `${border} on ${bg}`).toBeGreaterThanOrEqual(3)
        }
      }
    })

    it.each(['dark', 'light'] as const)('primary button text reaches 4.5:1 in every state (%s)', (theme) => {
      for (const bg of ['primary', 'primary-hover', 'primary-pressed']) {
        expect(contrast(color('on-primary', theme), color(bg, theme)), bg).toBeGreaterThanOrEqual(4.5)
      }
      expect(
        contrast(color('on-primary-disabled', theme), color('primary-disabled', theme)),
      ).toBeGreaterThanOrEqual(4.5)
    })

    it.each(['dark', 'light'] as const)('side menu: the current path is readable (%s)', (theme) => {
      // Text and icons (accent) of the selected item and of the group holding it.
      for (const bg of ['nav-selected-bg', 'bg-100', 'bg-200']) {
        expect(contrast(color('accent', theme), color(bg, theme)), bg).toBeGreaterThanOrEqual(4.5)
      }
      // The "[ ]" mark.
      expect(
        contrast(color('accent', theme), color('nav-selected-bg', theme)),
      ).toBeGreaterThanOrEqual(3)
      // The fill is a color of its own, not the hover fill.
      expect(color('nav-selected-bg', theme)).not.toBe(color('bg-200', theme))
    })

    it('secondary text, table headers and mono data are 1px smaller than the text they sit with', () => {
      expect(px('caption', 'fontSize')).toBe(px('body', 'fontSize') - 1)
      expect(px('label', 'fontSize')).toBe(px('table', 'fontSize') - 1)
      expect(px('code', 'fontSize')).toBe(px('table', 'fontSize') - 1)
    })

    it('table text and badges fit the compact row (4px padding top and bottom + 1px hairline)', () => {
      const row = parseInt(json.size.tokens.find((t) => t.name === 'row-compact')!.value, 10)
      expect(row).toBe(32)
      for (const style of ['table', 'badge']) {
        expect(px(style, 'lineHeight') + 4 * 2 + 1, style).toBeLessThanOrEqual(row)
      }
    })
  })

  it('rejects values that could escape a CSS declaration', () => {
    const json = JSON.parse(readFileSync(new URL('../../docs/ui/tokens.json', import.meta.url), 'utf8')) as TokensJson
    json.spacing.tokens[0] = { name: 'space-1', value: '4px; } body { display: none' }
    expect(() => generate(json, '')).toThrow(/invalid value/)
  })
})
