import { api } from './client'

export type SiteKind = 'datacenter' | 'location' | 'unit'
export const SITE_KINDS: readonly SiteKind[] = ['datacenter', 'location', 'unit']

export interface Tenant {
  id: string
  name: string
  contact: string | null
  expiry_threshold_days: number
  created_at: string
}

export interface TenantInput {
  name: string
  contact: string | null
  expiry_threshold_days: number
}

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
  list: () => api<Tenant[]>('/api/tenants'),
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
