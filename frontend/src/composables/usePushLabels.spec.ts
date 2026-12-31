import { describe, expect, it } from 'vitest'
import { createApp } from 'vue'

import type { Binding } from '@/api/targets'
import { i18n } from '@/i18n'

import { bindingRows } from './bindingRows'
import { scopeText, shortScopedText, usePushLabels } from './usePushLabels'

describe('M5 WP-4j where a FortiADC binding is', () => {
  let labels!: ReturnType<typeof usePushLabels>
  createApp({
    setup() {
      labels = usePushLabels()
      return () => null
    },
  })
    .use(i18n)
    .mount(document.createElement('div'))

  const scope = { vdom: 'global', group: 'sites', member: 1 }
  const usage = { used_by: ['root: www-vs', 'vd1: www-vs'], read_at: '2026-12-26T10:00:00Z' }

  it('is its virtual servers', () => {
    expect(labels.placed({ service: 'cert_group', scope, usage })).toBe(
      'Virtual Server（www-vs (root)、www-vs (vd1)）',
    )
    const second = { ...scope, member: 2 }
    expect(labels.placed({ service: 'cert_group', scope: second, usage })).toBe(
      'Virtual Server（www-vs (root)、www-vs (vd1) · 成員 2）',
    )
    expect([true, false, null].map(labels.clientSni)).toEqual(['啟用', '停用', '—'])
  })

  it('says which certificate of a group is the default one (M5 WP-4k)', () => {
    const several = { ...usage, is_default: true }
    const binding = { service: 'cert_group', scope, usage: several } as unknown as Binding
    expect(bindingRows([binding]).map(labels.row)[0]).toBe('Virtual Server（www-vs (root) · 預設）')
    const option = (details: Record<string, string>) => ({
      scope: { ...scope, member: 3 },
      details,
      used_by: [],
      unsupported: null,
    })
    const known = [
      { object_name: 'www-1', certificate_id: 'c', certificate_name: 'www', version_no: 2 },
    ]
    expect(labels.groupMember(option({ certificate: 'www-1', default: 'enable' }), known)).toBe(
      'www（第 2 版） · 成員 3 · 預設',
    )
    expect(labels.groupMember(option({ certificate: 'by-hand' }), known)).toBe('by-hand · 成員 3')
  })

  it('is one virtual server on its row, and names those that share it (M5 WP-4m)', () => {
    const own = { service: 'cert_group', scope: { ...scope, member: 2 }, usage }
    const binding = own as unknown as Binding
    const names = bindingRows([binding]).map(labels.row)
    expect(names).toEqual([
      'Virtual Server（www-vs (root) · 成員 2）',
      'Virtual Server（www-vs (vd1) · 成員 2）',
    ])
    expect(labels.sharing(binding)).toBe('www-vs (root)、www-vs (vd1)')
    const alone = { ...binding, usage: { ...usage, used_by: ['www-vs'] } }
    expect(labels.sharing(alone)).toBeNull()
    const management = { service: 'management', scope: {} } as unknown as Binding
    expect(labels.row({ binding: management, server: null })).toBe('管理介面')
  })

  it('has a line each for the narrow list cells (M5 WP-4q)', () => {
    const several = { ...usage, used_by: ['vd1: www-vs'], is_default: true }
    const binding = { service: 'cert_group', scope, usage: several } as unknown as Binding
    const management = { service: 'management', scope: {} } as unknown as Binding
    expect(bindingRows([binding]).map(labels.rowLines)).toEqual([
      ['Virtual Server', 'www-vs (vd1) · 預設'],
    ])
    expect(labels.rowLines({ binding: management, server: null })).toEqual(['管理介面'])
    expect(['p1', null].map(labels.sslProfileLines)).toEqual([['Client SSL', 'p1'], ['—']])
  })

  it('names a real server SSL profile and the DNS setting (M5 WP-4n)', () => {
    const profile = {
      service: 'server_ssl',
      scope: { vdom: 'vd1', profile: 'backend' },
    } as unknown as Binding
    const dns = { service: 'dns_tls', scope: { vdom: 'root' } } as unknown as Binding
    const rows = bindingRows([profile, dns])
    expect(rows.map(labels.row)).toEqual([
      'Real Server SSL（backend (vd1)）',
      'DNS over TLS/HTTPS',
    ])
    expect(rows.map(labels.rowLines)).toEqual([
      ['Real Server SSL', 'backend (vd1)'],
      ['DNS over TLS/HTTPS'],
    ])
    expect(rows.map(labels.rowProfile)).toEqual([['Server SSL', 'backend'], ['—']])
  })

  it('tells the entered SSL Check address from the right one (M5 WP-4m2)', () => {
    const wrong = (detail: string) => labels.stepDetail({ code: 'confirm_wrong_address', detail })
    expect(wrong('vd1: www-vs · 10.16.0.64:443 ≠ 172.16.0.164:443')).toBe(
      'www-vs (vd1) · 填的是 10.16.0.64:443，設備上是 172.16.0.164:443',
    )
    expect(wrong('10.16.0.64:443 ≠ 172.16.0.63:443, 172.16.0.64:443')).toBe(
      '填的是 10.16.0.64:443，設備上是 172.16.0.63:443, 172.16.0.64:443',
    )
    // A job from before, and every other step, as recorded.
    expect(wrong('vd1: www-vs · 172.16.0.164:443')).toBe('vd1: www-vs · 172.16.0.164:443')
    expect(labels.stepDetail({ code: null, detail: 'a ≠ b' })).toBe('a ≠ b')
    expect(labels.stepDetail({ code: null, detail: null })).toBe('')
  })

  it('is the certificate group when the read does not tell, never `global`', () => {
    expect(labels.placed({ service: 'cert_group', scope })).toBe(
      'Virtual Server（憑證群組名稱: sites）',
    )
  })

  it('stays as it was for the other services', () => {
    expect(labels.placed({ service: 'sslvpn', scope: { vdom: 'root' } })).toBe(
      'SSL VPN（VDOM: root）',
    )
    expect(labels.placed({ service: 'management', scope: {} })).toBe('管理介面')
  })
})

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

  it('puts the ADOM last, as JSONB lists it before the policy (M5 WP-2i)', () => {
    const adom = (key: string) => (key === 'adom' ? 'ADOM' : label(key))
    expect(shortScopedText('Server Policy', { adom: 'adom-a', policy: 'policy_162' }, adom)).toBe(
      'Server Policy: policy_162, ADOM: adom-a',
    )
    expect(shortScopedText('SNI', { sni: 'S', adom: 'adom-a', domain: '.*' }, adom)).toBe(
      'SNI: S, 網域: .*, ADOM: adom-a',
    )
    // A VDOM alone stays the main value (M5 WP-3).
    expect(shortScopedText('SSL VPN', { vdom: 'root' }, adom)).toBe('SSL VPN: root')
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

  it('puts where the place is after the other fields (M5 WP-2i)', () => {
    expect(scopeText({ adom: 'adom-a', policy: 'web1' }, label)).toBe('policy: web1, adom: adom-a')
  })
})
