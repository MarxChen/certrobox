import { describe, expect, it } from 'vitest'

import { EXPIRY_STATUSES } from '@/api/certificates'
import { STATUS_LEVELS } from '@/components/status'

import {
  CERT_LIST_DEFAULTS,
  EXPIRY_BADGE,
  colonHex,
  dateRange,
  dnAttribute,
  isExpiryStatus,
  listSort,
  shortHex,
  toCertificateFilter,
} from './certificateList'

describe('expiry badge', () => {
  it('maps every status to a StatusBadge level, and never to critical', () => {
    for (const status of EXPIRY_STATUSES) {
      expect(STATUS_LEVELS).toContain(EXPIRY_BADGE[status])
      expect(EXPIRY_BADGE[status]).not.toBe('critical')
    }
    expect(EXPIRY_BADGE.no_version).toBe('unknown')
  })
})

describe('toCertificateFilter', () => {
  it('leaves everything out by default', () => {
    expect(toCertificateFilter(CERT_LIST_DEFAULTS)).toEqual({
      q: null,
      status: null,
      issuer: null,
      tenant_id: null,
      site_id: null,
      tag: null,
      expires_after: null,
      expires_before: null,
    })
  })

  it('trims text, keeps known statuses only, and covers whole days', () => {
    const from = Date.UTC(2026, 11, 1)
    const to = Date.UTC(2026, 11, 31)
    const filter = toCertificateFilter({
      ...CERT_LIST_DEFAULTS,
      q: '  example.com ',
      tag: ' ',
      status: 'urgent',
      issuer: 'self_signed',
      from: String(from),
      to: String(to),
    })
    expect(filter.q).toBe('example.com')
    expect(filter.tag).toBeNull()
    expect(filter.status).toBe('urgent')
    expect(filter.issuer).toBe('self_signed')
    expect(filter.expires_after).toBe('2026-12-01T00:00:00.000Z')
    expect(filter.expires_before).toBe('2027-01-01T00:00:00.000Z')
    expect(toCertificateFilter({ ...CERT_LIST_DEFAULTS, status: 'red' }).status).toBeNull()
  })

  it('ignores a half or malformed date range', () => {
    expect(dateRange({ ...CERT_LIST_DEFAULTS, from: '1' })).toBeNull()
    expect(dateRange({ ...CERT_LIST_DEFAULTS, from: 'x', to: '2' })).toBeNull()
    expect(dateRange({ ...CERT_LIST_DEFAULTS, from: '1', to: '2' })).toEqual([1, 2])
  })
})

describe('helpers', () => {
  it('recognises statuses and sorts', () => {
    expect(isExpiryStatus('soon')).toBe(true)
    expect(isExpiryStatus('critical')).toBe(false)
    expect(isExpiryStatus(null)).toBe(false)
    expect(listSort(null)).toBe('days')
    expect(listSort('name')).toBe('name')
    expect(listSort('-name')).toBe('days')
  })

  it('reads one attribute of a DN', () => {
    expect(dnAttribute('CN=www.example.com,O=Example', 'CN')).toBe('www.example.com')
    expect(dnAttribute('O=Example\\, Inc.,CN=a.example', 'cn')).toBe('a.example')
    expect(dnAttribute('O=Example\\, Inc.', 'O')).toBe('Example, Inc.')
    expect(dnAttribute('O=Example', 'CN')).toBeNull()
    expect(dnAttribute('', 'CN')).toBeNull()
  })

  it('formats hex values', () => {
    expect(colonHex('abc')).toBe('0A:BC')
    expect(colonHex('a1b2')).toBe('A1:B2')
    expect(shortHex('0123456789abcdef0123')).toBe('0123456789abcdef…')
    expect(shortHex('abcd')).toBe('abcd')
  })
})
