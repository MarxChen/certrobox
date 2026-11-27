// @vitest-environment node
/**
 * The logo files in the frontend are copies of docs/ui/assets (the Docker build context has no
 * docs/), so they must not drift from the originals.
 */
import { readFileSync } from 'node:fs'

import { describe, expect, it } from 'vitest'

const COPIES: [copy: string, original: string][] = [
  ['./certrobox-mark-dark.svg', 'certrobox-mark-dark.svg'],
  ['./certrobox-mark-light.svg', 'certrobox-mark-light.svg'],
  ['../../../public/favicon.svg', 'certrobox-favicon.svg'],
]

function read(path: string): string {
  return readFileSync(new URL(path, import.meta.url), 'utf8')
}

describe('brand assets', () => {
  it.each(COPIES)('%s matches docs/ui/assets/%s', (copy, original) => {
    expect(read(copy)).toBe(read(`../../../../docs/ui/assets/${original}`))
  })

  it.each(COPIES)('%s is plain vector art (no scripts or external references)', (copy) => {
    const svg = read(copy)
    expect(svg).not.toMatch(/<script|<foreignObject|\bon[a-z]+\s*=|href="(?!#)|url\((?!#)/i)
  })
})
