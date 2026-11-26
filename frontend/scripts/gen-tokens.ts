/**
 * Regenerate src/styles/tokens.css, src/theme/tokens.ts and src/styles/components.css from
 * the design system export in docs/ui/. Run with `npm run tokens` after docs/ui changes.
 *
 * The outputs are committed: the Docker build context excludes docs/.
 */

import { readFileSync, writeFileSync } from 'node:fs'
import { fileURLToPath } from 'node:url'

import { generate, type TokensJson } from './tokens/generate.ts'

export const SOURCES = {
  tokens: new URL('../../docs/ui/tokens.json', import.meta.url),
  components: new URL('../../docs/ui/components.css', import.meta.url),
}

export const OUTPUTS = {
  tokensCss: new URL('../src/styles/tokens.css', import.meta.url),
  tokensTs: new URL('../src/theme/tokens.ts', import.meta.url),
  componentsCss: new URL('../src/styles/components.css', import.meta.url),
}

export function build(): ReturnType<typeof generate> {
  const json = JSON.parse(readFileSync(SOURCES.tokens, 'utf8')) as TokensJson
  return generate(json, readFileSync(SOURCES.components, 'utf8'))
}

if (process.argv[1] === fileURLToPath(import.meta.url)) {
  const result = build()
  for (const key of Object.keys(OUTPUTS) as (keyof typeof OUTPUTS)[]) {
    writeFileSync(OUTPUTS[key], result[key])
    console.log(`wrote ${fileURLToPath(OUTPUTS[key])}`)
  }
}
