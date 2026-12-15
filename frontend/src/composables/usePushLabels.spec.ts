import { describe, expect, it } from 'vitest'

import { scopeText } from './usePushLabels'

describe('M5 WP-1 scopeText', () => {
  const label = (key: string) => ({ vdom: 'VDOM' })[key] ?? key

  it('is empty for a binding without a scope', () => {
    expect(scopeText({}, label)).toBe('')
    expect(scopeText(null, label)).toBe('')
    expect(scopeText(undefined, label)).toBe('')
  })

  it('shows each value with its label, in the order given', () => {
    expect(scopeText({ vdom: 'root' }, label)).toBe('VDOM: root')
    expect(scopeText({ policy: 'web1', sni: true, port: 443 }, label)).toBe(
      'policy: web1, sni: true, port: 443',
    )
  })
})
