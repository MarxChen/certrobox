import { api, type Query } from './client'

/** Expiry status computed by the API (M2 WP-7a, Q-27 E2). */
export type ExpiryStatus = 'expired' | 'urgent' | 'soon' | 'valid' | 'no_version'
export const EXPIRY_STATUSES: readonly ExpiryStatus[] = [
  'expired',
  'urgent',
  'soon',
  'valid',
  'no_version',
]

export type CertSource = 'upload' | 'self_signed' | 'csr'

export interface SanEntry {
  type: string
  value: string
}

export interface CertVersion {
  id: string
  version_no: number
  is_current: boolean
  fingerprint_sha256: string
  subject_dn: string
  issuer_dn: string
  serial_number: string
  not_before: string
  not_after: string
  san: SanEntry[]
  /** Intermediates stored with the version (the root is never stored). */
  chain_length: number
  source: CertSource
  key_reused: boolean
  created_at: string
}

export interface Certificate {
  id: string
  tenant_id: string
  name: string
  tags: string[]
  /** No Site: the whole tenant shares the certificate. */
  site_ids: string[]
  /** Own expiry threshold; null uses the tenant's. */
  expiry_notify_days: number | null
  current_version: CertVersion | null
  created_at: string
  updated_at: string
  /** Null without a current version. */
  days_remaining: number | null
  expiry_status: ExpiryStatus
  /** Threshold in effect: own expiry_notify_days, else the tenant's. */
  threshold_days: number
  urgent_days: number
  version_count: number
  pending_csr: boolean
}

export interface CertificatePage {
  items: Certificate[]
  total: number
}

export type StatusCounts = Record<ExpiryStatus, number> & { total: number }

export interface IssuerCount {
  /** Null on the self-signed row. */
  issuer_dn: string | null
  self_signed: boolean
  count: number
}

export interface ChainEntry {
  kind: 'leaf' | 'intermediate'
  subject_dn: string
  issuer_dn: string
  self_signed: boolean
  fingerprint_sha256: string
  serial_number: string
  not_before: string
  not_after: string
}

/** `issuer` value of the self-signed row. */
export const SELF_SIGNED = 'self_signed'

export interface CertificateFilter {
  tenant_id?: string | null
  site_id?: string | null
  /** Name, subject, SAN, serial number or SHA-256 fingerprint. */
  q?: string | null
  tag?: string | null
  /** ISO 8601. */
  expires_after?: string | null
  expires_before?: string | null
  /** Issuer DN of the current version, or SELF_SIGNED. */
  issuer?: string | null
  /** One status (the API also accepts several). */
  status?: ExpiryStatus | null
}

export type CertificateSort = 'days' | 'name'

export interface CertificateUpdate {
  name?: string
  tags?: string[]
  site_ids?: string[]
  expiry_notify_days?: number | null
}

function toQuery(filter: CertificateFilter): Query {
  return { ...filter }
}

export const certificatesApi = {
  list: (filter: CertificateFilter, sort: CertificateSort, limit: number, offset: number) =>
    api<CertificatePage>('/api/certificates', {
      query: { ...toQuery(filter), sort, limit, offset },
    }),
  /** Counts per status under the filter (its status is ignored). */
  summary: (filter: CertificateFilter) =>
    api<StatusCounts>('/api/certificates/summary', { query: toQuery(filter) }),
  /** Issuers with counts under the filter (its issuer is ignored). */
  issuers: (filter: CertificateFilter) =>
    api<IssuerCount[]>('/api/certificates/issuers', { query: toQuery(filter) }),
  get: (id: string) => api<Certificate>(`/api/certificates/${id}`),
  versions: (id: string) => api<CertVersion[]>(`/api/certificates/${id}/versions`),
  chain: (id: string, versionId: string) =>
    api<ChainEntry[]>(`/api/certificates/${id}/versions/${versionId}/chain`),
  update: (id: string, body: CertificateUpdate) =>
    api<Certificate>(`/api/certificates/${id}`, { method: 'PATCH', body }),
  setCurrentVersion: (id: string, versionId: string) =>
    api<Certificate>(`/api/certificates/${id}/current-version`, {
      method: 'PUT',
      body: { version_id: versionId },
    }),
}
