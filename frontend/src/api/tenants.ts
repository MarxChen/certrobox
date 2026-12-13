import { api } from './client'

export type SiteKind = 'datacenter' | 'location' | 'unit'
export const SITE_KINDS: readonly SiteKind[] = ['datacenter', 'location', 'unit']

export interface Tenant {
  id: string
  name: string
  contact: string | null
  expiry_threshold_days: number
  /** "Urgent" within this many days; never above the threshold (Q-27 E2). */
  expiry_urgent_days: number
  /** Idle logout for this customer's accounts (1-480 minutes); null: the platform default. */
  session_idle_minutes: number | null
  created_at: string
}

export interface TenantInput {
  name: string
  contact: string | null
  expiry_threshold_days: number
  expiry_urgent_days: number
  /** null (sent explicitly) goes back to the platform default; left out keeps the value. */
  session_idle_minutes?: number | null
}

/** Default urgent days of a new tenant (DS v1.3: 7), capped by its threshold like the API. */
export const DEFAULT_URGENT_DAYS = 7

export interface Site {
  id: string
  tenant_id: string
  name: string
  kind: SiteKind
  description: string | null
  created_at: string
}

export interface SiteInput {
  name: string
  kind: SiteKind
  description: string | null
}

export const tenantsApi = {
  /** `q`: the tenant's name, or the name of one of its Sites the caller can read (UI v2 WP-5). */
  list: (q?: string | null) => api<Tenant[]>('/api/tenants', { query: { q } }),
  get: (id: string) => api<Tenant>(`/api/tenants/${id}`),
  create: (body: TenantInput) => api<Tenant>('/api/tenants', { method: 'POST', body }),
  update: (id: string, body: Partial<TenantInput>) =>
    api<Tenant>(`/api/tenants/${id}`, { method: 'PATCH', body }),
  remove: (id: string) => api<void>(`/api/tenants/${id}`, { method: 'DELETE' }),
}

export const sitesApi = {
  /** Sites the caller can see, optionally of one tenant. */
  list: (tenantId?: string) => api<Site[]>('/api/sites', { query: { tenant_id: tenantId } }),
  create: (tenantId: string, body: SiteInput) =>
    api<Site>(`/api/tenants/${tenantId}/sites`, { method: 'POST', body }),
  update: (id: string, body: Partial<SiteInput>) =>
    api<Site>(`/api/sites/${id}`, { method: 'PATCH', body }),
  remove: (id: string) => api<void>(`/api/sites/${id}`, { method: 'DELETE' }),
}
