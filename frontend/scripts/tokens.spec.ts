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

  it('rejects values that could escape a CSS declaration', () => {
    const json = JSON.parse(readFileSync(new URL('../../docs/ui/tokens.json', import.meta.url), 'utf8')) as TokensJson
    json.spacing.tokens[0] = { name: 'space-1', value: '4px; } body { display: none' }
    expect(() => generate(json, '')).toThrow(/invalid value/)
  })
})
