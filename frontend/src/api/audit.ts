import { api, download, type Query } from './client'

export type AuditResult = 'success' | 'failure'

export interface AuditLog {
  id: number
  ts: string
  tenant_id: string | null
  site_id: string | null
  actor_user_id: string | null
  actor_label: string
  source_ip: string | null
  action: string
  object_type: string | null
  object_id: string | null
  result: AuditResult
  reason: string | null
  trace_id: string | null
  details: Record<string, unknown>
  prev_hash: string
  hash: string
  tenant_name: string | null
  site_name: string | null
  /** Push target and certificate the record is about (derived when reading, not hashed). */
  target_name: string | null
  certificate_name: string | null
}

export interface AuditPage {
  items: AuditLog[]
  next_before_id: number | null
}

export interface AuditFilter {
  tenant_id?: string | null
  site_id?: string | null
  actor_user_id?: string | null
  /** Prefix of the actor's username. */
  actor?: string | null
  action?: string | null
  /** Category, e.g. "user." */
  action_prefix?: string | null
  object_type?: string | null
  object_id?: string | null
  trace_id?: string | null
  result?: AuditResult | null
  /** ISO 8601, inclusive. */
  since?: string | null
  /** ISO 8601, exclusive. */
  until?: string | null
  /** Show audit.read / audit.export records. */
  include_access_logs?: boolean
}

export interface AuditScopes {
  platform: boolean
  tenants: { id: string; name: string }[]
  sites: { id: string; tenant_id: string; name: string }[]
}

/** Action categories offered as filters (action_prefix). */
export const ACTION_CATEGORIES = [
  'auth.',
  'account.',
  'session.',
  'security.',
  'user.',
  'role.',
  'totp.',
  'trusted_ip.',
  'password.',
  'password_policy.',
  'idp.',
  'user_identity.',
  'tenant.',
  'site.',
  'certificate.',
  'truststore.',
  'target.',
  'binding.',
  'push.',
  'cleanup.',
  'settings.',
  'audit.',
] as const

function toQuery(filter: AuditFilter): Query {
  return { ...filter }
}

export const auditApi = {
  list: (filter: AuditFilter, beforeId?: number | null, limit = 100) =>
    api<AuditPage>('/api/audit-logs', {
      query: { ...toQuery(filter), before_id: beforeId, limit },
    }),
  scopes: () => api<AuditScopes>('/api/audit-logs/scopes'),
  /** `columns`: CSV columns in output order (all of them when omitted). */
  exportCsv: (filter: AuditFilter, columns?: readonly string[]) =>
    download(
      '/api/audit-logs/export.csv',
      { ...toQuery(filter), columns: columns?.join(',') },
      'crx-audit.csv',
    ),
}
