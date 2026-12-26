import { describe, expect, it } from 'vitest'

import { CHECK_STATES, type Binding, type DeviceKind } from '@/api/targets'

import {
  CHECK_LEVEL,
  canCheck,
  replaceBinding,
  storedAddress,
  targetCheckAddress,
  usesTargetAddress,
} from './bindingCheck'
import { isIpLiteral } from './targets'

const KIND: DeviceKind = {
  kind: 'proxmox',
  default_port: 8006,
  services: ['management', 'web'],
  params: {},
  credential: {},
  management_service: 'management',
  removable_services: ['management'],
  scopes: {},
}

describe('WP-4c SSL Check', () => {
  it('colors every state; match green, mismatch red, unreachable orange, none gray', () => {
    for (const state of CHECK_STATES) expect(CHECK_LEVEL[state]).toBeDefined()
    expect(CHECK_LEVEL.match).toBe('valid')
    expect(CHECK_LEVEL.mismatch).toBe('critical')
    expect(CHECK_LEVEL.unreachable).toBe('urgent')
    expect(CHECK_LEVEL.not_set).toBe('unknown')
    expect(CHECK_LEVEL.not_checked).toBe('unknown')
  })

  it('checks now only when there is an address', () => {
    expect(canCheck({ check_state: 'not_set' })).toBe(false)
    expect(canCheck({ check_state: 'not_checked' })).toBe(true)
    expect(canCheck({ check_state: 'unreachable' })).toBe(true)
  })

  it('falls back to the target address only on the management service', () => {
    expect(usesTargetAddress(KIND, 'management')).toBe(true)
    expect(usesTargetAddress(KIND, 'web')).toBe(false)
    expect(usesTargetAddress(KIND, null)).toBe(false)
    expect(usesTargetAddress({ ...KIND, management_service: null }, 'management')).toBe(false)
    expect(usesTargetAddress(undefined, 'management')).toBe(false)
  })

  it('writes the target address like the backend', () => {
    expect(targetCheckAddress({ host: '10.16.0.249', ip: null, port: 8006 })).toBe(
      '10.16.0.249:8006',
    )
    expect(targetCheckAddress({ host: 'pve.example', ip: '10.16.0.249', port: 8006 })).toBe(
      'pve.example@10.16.0.249:8006',
    )
    expect(targetCheckAddress({ host: '2001:db8::1', ip: null, port: 443 })).toBe(
      '[2001:db8::1]:443',
    )
    expect(targetCheckAddress({ host: 'pve.example', ip: '2001:db8::1', port: 443 })).toBe(
      'pve.example@[2001:db8::1]:443',
    )
  })

  it('stores nothing while the address is still the target\'s own', () => {
    const own = 'pve.example@10.16.0.249:8006'
    expect(storedAddress(own, own)).toBeNull()
    expect(storedAddress(` ${own} `, own)).toBeNull()
    expect(storedAddress('', own)).toBeNull()
    expect(storedAddress(' 10.16.0.250:8006 ', own)).toBe('10.16.0.250:8006')
    // Another service: nothing is the target's own.
    expect(storedAddress(own, null)).toBe(own)
    expect(storedAddress('  ', null)).toBeNull()
  })

  it('replaces one binding by id, keeping the order', () => {
    const a = { id: 'a', check_state: 'not_checked' } as Binding
    const b = { id: 'b', check_state: 'not_checked' } as Binding
    const updated = { ...b, check_state: 'match' } as Binding
    expect(replaceBinding([a, b], updated).map((x) => [x.id, x.check_state])).toEqual([
      ['a', 'not_checked'],
      ['b', 'match'],
    ])
  })
})

describe('WP-4c host that is an IP', () => {
  it.each([
    ['10.16.0.249', true],
    [' 10.16.0.249 ', true],
    ['2001:db8::1', true],
    ['[2001:db8::1]', true],
    ['256.1.1.1', false],
    ['pve249.example', false],
    ['10.16.0', false],
    ['', false],
  ])('%s → %s', (host, expected) => {
    expect(isIpLiteral(host)).toBe(expected)
  })
})
