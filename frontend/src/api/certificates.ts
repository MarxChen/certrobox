import { api, download, downloadWith, type Query } from './client'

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
  /** May be shown as a server's certificate (M5 WP-4n3); null when unknown. */
  server_auth?: boolean | null
  /** May be shown as a client's certificate: no extended key usage, or one that allows it (M5
   * WP-4n); null when unknown. */
  client_auth?: boolean | null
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

// --- import, self-signed and CSR (M2 WP-3 / WP-6 APIs, screens in WP-7b) ------------------

/** reject: nothing was imported; warning / info: imported, listed in the result. */
export type FindingSeverity = 'reject' | 'warning' | 'info'
export const FINDING_SEVERITIES: readonly FindingSeverity[] = ['reject', 'warning', 'info']

/** One check result of an import (fixed codes; details hold limits, positions, names). */
export interface Finding {
  code: string
  severity: FindingSeverity
  fingerprint: string | null
  detail: Record<string, string | number | boolean>
}

export interface ImportOptions {
  /** Deployment switch (M2-Q13): off, nothing with a private key can be uploaded. */
  private_key_upload_enabled: boolean
  max_bytes: number
  max_files: number
  max_certs: number
  password_max_length: number
}

export interface UploadBody {
  /** Base64 of each file's bytes; file names are not sent. */
  files: { data: string }[]
  /** PFX / encrypted key password, used to decrypt only. */
  password?: string
}

export interface NewCertificate {
  /** Required for system administrators. */
  tenant_id?: string | null
  name: string
  tags: string[]
  site_ids: string[]
  expiry_notify_days: number | null
}

export type KeyAlgorithm = 'rsa2048' | 'rsa3072' | 'rsa4096' | 'ec_p256' | 'ec_p384'
export const KEY_ALGORITHMS: readonly KeyAlgorithm[] = [
  'rsa2048',
  'rsa3072',
  'rsa4096',
  'ec_p256',
  'ec_p384',
]

export type Usage = 'server_auth' | 'client_auth'

export interface SubjectInput {
  cn?: string
  o?: string
  ou?: string
  l?: string
  st?: string
  c?: string
}

export interface SanInput {
  type: 'dns' | 'ip'
  value: string
}

export interface IssueSpec {
  algorithm: KeyAlgorithm
  subject: SubjectInput
  san: SanInput[]
}

export interface SelfSignedSpec extends IssueSpec {
  validity_days: number
  eku: Usage[]
}

export interface ImportResult {
  certificate: Certificate
  version: CertVersion
  findings: Finding[]
}

export type CsrStatus = 'pending' | 'completed' | 'cancelled'

export interface Csr {
  id: string
  certificate_id: string
  algorithm: KeyAlgorithm
  subject_dn: string
  san: SanEntry[]
  public_key_sha256: string
  status: CsrStatus
  /** The version made from the signed certificate (completed only). */
  version_id: string | null
  created_by: string | null
  created_at: string
  closed_at: string | null
}

export interface CsrResult {
  certificate: Certificate
  csr: Csr
  /** The CSR in PEM, to hand to the CA. */
  pem: string
}

// --- download and chain completion (M2 WP-4 / WP-5 APIs, screens in WP-7c) --------------

/** Formats without the private key: cert.read, audited, no reason or re-verification. */
export type PublicFormat = 'fullchain' | 'cert' | 'chain' | 'der'
export const PUBLIC_FORMATS: readonly PublicFormat[] = ['fullchain', 'cert', 'chain', 'der']
/** Formats with the private key: cert.key_download, the deployment switch, a reason and a
 * recent re-verification (M2-Q03 C, M2-Q13c). */
export type KeyFormat = 'key' | 'bundle' | 'pfx'
export const KEY_FORMATS: readonly KeyFormat[] = ['key', 'bundle', 'pfx']
export type DownloadFormat = PublicFormat | KeyFormat
export type PfxAlgorithm = 'aes256' | '3des'

export interface DownloadOptions {
  /** Deployment switch (M2-Q13c): off, key, bundle and PFX answer 403. */
  private_key_download_enabled: boolean
  pfx_password_min_length: number
  pfx_password_max_length: number
  pfx_algorithms: PfxAlgorithm[]
  reason_max_length: number
  reauth_max_age_minutes: number
}

export interface KeyDownloadBody {
  format: KeyFormat
  reason: string
  pfx_password?: string
  pfx_algorithm?: PfxAlgorithm
}

/** Where a chain certificate came from: already stored, another version of the tenant, AIA. */
export type ChainSource = 'stored' | 'tenant' | 'aia'

export interface ChainCert {
  subject_dn: string
  fingerprint_sha256: string
  not_after: string
  source: ChainSource
}

export interface AiaAttempt {
  url: string
  host: string | null
  code: string
}

export interface ChainCompletionResult {
  changed: boolean
  root_reached: boolean
  /** Intermediates, the leaf's issuer first; the root is never stored. */
  before: ChainCert[]
  after: ChainCert[]
  root: ChainCert | null
  aia: AiaAttempt[]
  findings: Finding[]
  /** Candidates that failed the certificate checks and were not used. */
  excluded: Finding[]
  version: CertVersion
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
  /** Upload switch and limits; needs cert.write somewhere. */
  importOptions: () => api<ImportOptions>('/api/certificates/import-options'),
  /** Import a new certificate (always with its private key, M2-Q10). */
  create: (body: NewCertificate & UploadBody) =>
    api<ImportResult>('/api/certificates', { method: 'POST', body }),
  /** Import a new version: the key may come along, match the pending CSR or be reused. */
  createVersion: (id: string, body: UploadBody) =>
    api<ImportResult>(`/api/certificates/${id}/versions`, { method: 'POST', body }),
  createSelfSigned: (body: NewCertificate & SelfSignedSpec) =>
    api<ImportResult>('/api/certificates/self-signed', { method: 'POST', body }),
  createSelfSignedVersion: (id: string, body: SelfSignedSpec) =>
    api<ImportResult>(`/api/certificates/${id}/versions/self-signed`, { method: 'POST', body }),
  /** A new certificate without versions, and its pending CSR. */
  createWithCsr: (body: NewCertificate & IssueSpec) =>
    api<CsrResult>('/api/certificates/csr', { method: 'POST', body }),
  /** A renewal CSR for an existing certificate (one pending at a time). */
  createCsr: (id: string, body: IssueSpec) =>
    api<CsrResult>(`/api/certificates/${id}/csrs`, { method: 'POST', body }),
  csrs: (id: string) => api<Csr[]>(`/api/certificates/${id}/csrs`),
  /** Save the CSR PEM (audited as a download). */
  downloadCsr: (id: string, csrId: string) =>
    download(`/api/certificates/${id}/csrs/${csrId}/download`, undefined, 'request.csr'),
  cancelCsr: (id: string, csrId: string) =>
    api<Csr>(`/api/certificates/${id}/csrs/${csrId}/cancel`, { method: 'POST' }),
  /** Download switch and limits; needs cert.read somewhere. */
  downloadOptions: () => api<DownloadOptions>('/api/certificates/download-options'),
  /** Save a public format of a version (audited). */
  download: (id: string, versionId: string, format: PublicFormat) =>
    download(
      `/api/certificates/${id}/versions/${versionId}/download`,
      { format },
      'certificate',
    ),
  /** Save a format with the private key; POST so the reason and password stay out of URLs. */
  downloadKey: (id: string, versionId: string, body: KeyDownloadBody) =>
    downloadWith(
      `/api/certificates/${id}/versions/${versionId}/key-download`,
      { method: 'POST', body },
      'certificate',
    ),
  /** Complete the stored chain (tenant intermediates, then AIA through the worker; ~35 s). */
  completeChain: (id: string, versionId: string) =>
    api<ChainCompletionResult>(
      `/api/certificates/${id}/versions/${versionId}/complete-chain`,
      { method: 'POST' },
    ),
}
