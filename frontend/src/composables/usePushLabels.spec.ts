import { describe, expect, it } from 'vitest'

import { scopeText, shortScopedText } from './usePushLabels'

describe('M5 WP-2e shortScopedText', () => {
  const label = (key: string) => ({ domain: '網域', policy: 'Server Policy 名稱' })[key] ?? key

  it('is the service alone without a scope', () => {
    expect(shortScopedText('管理介面', {}, label)).toBe('管理介面')
    expect(shortScopedText('管理介面', null, label)).toBe('管理介面')
  })

  it('shows the first value bare and labels the rest', () => {
    expect(shortScopedText('Server Policy', { policy: 'policy_162' }, label)).toBe(
      'Server Policy: policy_162',
    )
    expect(shortScopedText('SNI', { sni: 'SNI_172.16.0.161', domain: '.*' }, label)).toBe(
      'SNI: SNI_172.16.0.161, 網域: .*',
    )
  })
})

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
