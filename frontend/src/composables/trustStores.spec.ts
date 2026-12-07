import { describe, expect, it } from 'vitest'

import type { TrustRoot, TrustStorePlatform } from '@/api/trustStores'

import { anyPending, constraintSummary, mebibytes, updateState } from './trustStores'

function platform(over: Partial<TrustStorePlatform> = {}): TrustStorePlatform {
  return {
    platform: 'mozilla',
    source_url: 'https://example.test/list.csv',
    active: null,
    version_count: 0,
    refresh_requested_at: null,
    refresh_pending: false,
    last_checked_at: null,
    last_result: null,
    last_error_code: null,
    ...over,
  }
}

const ACTIVE = { id: 'v1', created_at: '2026-12-07T00:00:00Z', source: 'online', root_count: 3 } as const

describe('updateState', () => {
  it('pending wins over the last result', () => {
    expect(updateState(platform({ refresh_pending: true, last_result: 'failed' }))).toEqual({
      level: 'running',
      key: 'pending',
    })
  })

  it('a failure is a warning while a version is in use, critical without one', () => {
    expect(updateState(platform({ last_result: 'failed', active: ACTIVE })).level).toBe('soon')
    expect(updateState(platform({ last_result: 'failed' })).level).toBe('critical')
  })

  it('never checked: unknown without a version, valid with an uploaded one', () => {
    expect(updateState(platform())).toEqual({ level: 'unknown', key: 'never' })
    expect(updateState(platform({ active: { ...ACTIVE, source: 'upload' } })).level).toBe('valid')
  })

  it('created and unchanged are fine', () => {
    expect(updateState(platform({ last_result: 'created', active: ACTIVE })).key).toBe('created')
    expect(updateState(platform({ last_result: 'unchanged', active: ACTIVE })).key).toBe(
      'unchanged',
    )
  })
})

describe('constraintSummary', () => {
  it('lists constraint columns only', () => {
    const root: TrustRoot = {
      sha256: 'a'.repeat(64),
      subject: 'CN=Root',
      issuer: 'CN=Root',
      not_before: '2020-01-01T00:00:00Z',
      not_after: '2040-01-01T00:00:00Z',
      attrs: {
        'Mozilla Status': 'Included',
        'CA Owner': 'Owner',
        'Distrust for TLS After Date': '2026.04.15',
      },
    }
    expect(constraintSummary(root)).toEqual(['Distrust for TLS After Date: 2026.04.15'])
    expect(constraintSummary({ ...root, attrs: {} })).toEqual([])
  })
})

describe('helpers', () => {
  it('mebibytes rounds down', () => {
    expect(mebibytes(8 * 1024 * 1024)).toBe(8)
    expect(mebibytes(7 * 1024 * 1024 + 5)).toBe(7)
  })

  it('anyPending', () => {
    expect(anyPending([platform(), platform({ refresh_pending: true })])).toBe(true)
    expect(anyPending([platform()])).toBe(false)
  })
})
