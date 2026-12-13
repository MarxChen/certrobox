import type { ExpiryStatus } from './certificates'
import { api } from './client'

/**
 * Global search (UI v2 WP-5): the top bar's grouped results. Each group is filtered by the API
 * exactly like its own list (tenant and Site scope); the tenant / Site group is only returned
 * to platform accounts.
 */

export const SEARCH_MIN_LENGTH = 2

export interface SearchCertificate {
  id: string
  name: string
  tenant_id: string
  tenant_name: string
  subject_dn: string | null
  expiry_status: ExpiryStatus
  days_remaining: number | null
}

export interface SearchTarget {
  id: string
  name: string
  kind: string
  host: string
  port: number
  tenant_id: string
  tenant_name: string
  site_id: string
  site_name: string
}

export interface SearchOrganization {
  kind: 'tenant' | 'site'
  id: string
  name: string
  tenant_id: string
  /** The Site's tenant; null for a tenant. */
  tenant_name: string | null
}

export interface Hits<T> {
  items: T[]
  total: number
}

export interface SearchResult {
  q: string
  limit: number
  certificates: Hits<SearchCertificate>
  targets: Hits<SearchTarget>
  /** null for tenant accounts. */
  organizations: Hits<SearchOrganization> | null
}

export const searchApi = {
  search: (q: string) => api<SearchResult>('/api/search', { query: { q } }),
}
