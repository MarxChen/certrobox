/**
 * Certificate list state (M2 WP-7a): URL filters to API filters, sort, and how an expiry
 * status is drawn. The status itself is computed by the API (Q-27 E2); nothing here
 * recomputes it.
 */

import {
  EXPIRY_STATUSES,
  type CertificateFilter,
  type CertificateSort,
  type ExpiryStatus,
} from '@/api/certificates'
import type { StatusLevel } from '@/components/status'

import type { ListFilters } from './useListQuery'

/** StatusBadge level per expiry status (DS v1.3: yellow, orange, magenta; grey for none). */
export const EXPIRY_BADGE: Readonly<Record<ExpiryStatus, StatusLevel>> = {
  expired: 'expired',
  urgent: 'urgent',
  soon: 'soon',
  valid: 'valid',
  no_version: 'unknown',
}

/** Filters kept in the URL query (useListQuery); dates are epoch milliseconds. */
export interface CertListFilters extends ListFilters {
  q: string | null
  status: string | null
  issuer: string | null
  tenant_id: string | null
  site_id: string | null
  tag: string | null
  from: string | null
  to: string | null
}

export const CERT_LIST_DEFAULTS: CertListFilters = {
  q: null,
  status: null,
  issuer: null,
  tenant_id: null,
  site_id: null,
  tag: null,
  from: null,
  to: null,
}

const DAY_MS = 24 * 60 * 60 * 1000

export function isExpiryStatus(value: string | null): value is ExpiryStatus {
  return value !== null && (EXPIRY_STATUSES as readonly string[]).includes(value)
}

function epoch(value: string | null): number | null {
  if (value === null) return null
  const n = Number(value)
  return Number.isFinite(n) ? n : null
}

/** The date range [from, to] as epoch milliseconds, when both ends are valid. */
export function dateRange(filters: CertListFilters): [number, number] | null {
  const from = epoch(filters.from)
  const to = epoch(filters.to)
  return from === null || to === null ? null : [from, to]
}

/**
 * API filters from the URL filters. The date range picks whole days: expiring on or after the
 * first day, and before the day after the last one. Unknown statuses are dropped.
 */
export function toCertificateFilter(filters: CertListFilters): CertificateFilter {
  const range = dateRange(filters)
  return {
    q: filters.q?.trim() || null,
    status: isExpiryStatus(filters.status) ? filters.status : null,
    issuer: filters.issuer,
    tenant_id: filters.tenant_id,
    site_id: filters.site_id,
    tag: filters.tag?.trim() || null,
    expires_after: range ? new Date(range[0]).toISOString() : null,
    expires_before: range ? new Date(range[1] + DAY_MS).toISOString() : null,
  }
}

/** The list sorts by remaining days unless the URL asks for names. */
export function listSort(sort: string | null): CertificateSort {
  return sort === 'name' ? 'name' : 'days'
}

/** "123456…" shortened for a table cell; the full value goes in a tooltip. */
export function shortHex(value: string, keep = 16): string {
  return value.length > keep ? `${value.slice(0, keep)}…` : value
}

/**
 * First value of `attr` (e.g. "CN") in an RFC 4514 DN as the API returns it
 * ("CN=www.example.com,O=Example\, Inc."); escaped characters are unescaped.
 */
export function dnAttribute(dn: string, attr: string): string | null {
  const parts: string[] = []
  let current = ''
  for (let i = 0; i < dn.length; i += 1) {
    const c = dn[i]
    if (c === '\\' && i + 1 < dn.length) {
      current += dn[i + 1]
      i += 1
    } else if (c === ',' || c === '+') {
      parts.push(current)
      current = ''
    } else {
      current += c
    }
  }
  parts.push(current)
  const prefix = `${attr.toUpperCase()}=`
  const hit = parts.find((p) => p.trim().toUpperCase().startsWith(prefix))
  return hit === undefined ? null : hit.trim().slice(prefix.length)
}

/** "aa:bb:cc" form of a lowercase hex fingerprint or serial number. */
export function colonHex(value: string): string {
  const even = value.length % 2 ? `0${value}` : value
  return (even.match(/../g) ?? []).join(':').toUpperCase()
}
