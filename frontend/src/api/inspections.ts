import { api, download, type Query } from './client'
import type { UploadBody } from './certificates'
import type { TrustPlatform } from './trustStores'

/** What a result inspected (M3 WP-4). */
export type InspectionKind = 'online' | 'file' | 'version'
export const INSPECTION_KINDS: readonly InspectionKind[] = ['online', 'file', 'version']

export type InspectionStatus = 'queued' | 'running' | 'done' | 'failed'
export const INSPECTION_STATUSES: readonly InspectionStatus[] = [
  'queued',
  'running',
  'done',
  'failed',
]

export type Verdict = 'ok' | 'warning' | 'error'
export const VERDICTS: readonly Verdict[] = ['ok', 'warning', 'error']

export type KeyPairResult = 'match' | 'mismatch'

// --- the report (backend app/checker/report.py) -----------------------------------------------

export type Severity = 'error' | 'warning' | 'info'
export type SentRole = 'leaf' | 'intermediate' | 'cross' | 'root' | 'extra'
export type ChainRole = 'leaf' | 'intermediate' | 'root'
export type ChainSource = 'sent' | 'aia' | 'trust_store'
export type PlatformOutcome = 'trusted' | 'untrusted' | 'not_checked'
export type ProtocolSupport = 'supported' | 'unsupported' | 'unknown'
export type DetailValue = string | number | boolean | null | string[]

export interface CheckFinding {
  code: string
  severity: Severity
  /** The certificate concerned, when there is one. */
  sha256: string | null
  detail: Record<string, DetailValue>
}

export interface CertInfo {
  sha256: string
  der_b64: string
  subject: string
  issuer: string
  serial: string
  not_before: string
  not_after: string
  /** For example "RSA 2048", "EC secp256r1". */
  key: string
  signature_hash: string
  is_ca: boolean
  self_signed: boolean
  san_dns: string[]
  san_ip: string[]
}

export interface SentEntry {
  /** 1-based position in what the server sent. */
  position: number
  /** 1-based position in the expected chain; null when not on it. */
  expected_position: number | null
  sha256: string
  role: SentRole
}

export interface ChainEntry {
  sha256: string
  role: ChainRole
  source: ChainSource
}

export interface PlatformReason {
  code: string
  sha256: string | null
}

export interface PlatformResult {
  platform: TrustPlatform
  result: PlatformOutcome
  /** Leaf first, ending with the platform's root; empty when no path reached a root. */
  path: string[]
  reasons: PlatformReason[]
  store_version_id: string | null
  constraints: Record<string, string>
  unparsed: string[]
}

export interface RevocationResult {
  sha256: string
  status: 'good' | 'revoked' | 'unknown'
  method: 'ocsp' | 'crl' | null
  /** Why unknown (a code), or the revocation reason as published. */
  reason: string | null
  revoked_at: string | null
}

export interface ServerGuess {
  /** A fixed code ("fortigate", "nginx", ...) or "unknown". */
  type: string
  evidence: 'server' | 'title' | 'location' | null
}

export interface PolicyResult {
  policy_id: string
  /** The policy's name at inspection time. */
  name: string
  status: 'done' | 'not_done'
  reasons: string[]
}

export interface AddressReport {
  ip: string | null
  /** "ok", "egress_timeout", ...; "file" for file and version checks. */
  probe_result: string
  /** Negotiated version ("TLSv1.3"); absent in results stored before it was recorded. */
  tls_version?: string | null
  /** TLS 1.0–1.3 support ("tls1_0" ...); absent or empty when not recorded. */
  protocols?: Record<string, ProtocolSupport>
  verdict: Verdict
  certificates: CertInfo[]
  sent: SentEntry[]
  expected_chain: ChainEntry[]
  platforms: PlatformResult[]
  revocation: RevocationResult[]
  server: ServerGuess | null
  findings: CheckFinding[]
  policies: PolicyResult[]
}

export interface InspectionReport {
  host: string | null
  port: number | null
  sni: string | null
  checked_at: string
  verdict: Verdict
  addresses: AddressReport[]
  /** Findings about the target as a whole (no address checked, leaves differ...). */
  findings: CheckFinding[]
}

// --- results -----------------------------------------------------------------------------------

export interface Inspection {
  id: string
  batch_id: string | null
  kind: InspectionKind
  target: string | null
  certificate_id: string | null
  version_id: string | null
  tenant_id: string | null
  site_id: string | null
  /** A queued or running inspection older than ten minutes reads as failed (inspection_lost). */
  status: InspectionStatus
  verdict: Verdict | null
  error_code: string | null
  key_pair_result: KeyPairResult | null
  /** The leaf's common name (else first SAN) once done; names file and version results. */
  leaf_name: string | null
  created_by: string | null
  created_at: string
  started_at: string | null
  finished_at: string | null
}

export interface InspectionDetail extends Inspection {
  report: InspectionReport | null
}

export interface InspectionPage {
  items: Inspection[]
  total: number
}

export interface BatchQueued {
  batch_id: string
  items: Inspection[]
}

export interface InspectionOptions {
  wildcard_subdomains: string[]
  max_lines: number
  max_targets: number
  max_outstanding: number
  file_max_bytes: number
  file_max_files: number
  file_max_certs: number
  private_key_upload_enabled: boolean
}

export interface InspectionFilter {
  batch_id?: string | null
  tenant_id?: string | null
  site_id?: string | null
  kind?: InspectionKind | null
  verdict?: Verdict | null
  status?: InspectionStatus | null
  created_after?: string | null
  created_before?: string | null
}

export interface Owner {
  /** Omitted: the caller's only tenant; for a system administrator, the platform. */
  tenant_id?: string | null
  site_id?: string | null
}

const BASE = '/api/inspections'

export const inspectionsApi = {
  options: () => api<InspectionOptions>(`${BASE}/options`),
  online: (targets: string[], owner: Owner = {}) =>
    api<BatchQueued>(`${BASE}/online`, { method: 'POST', body: { targets, ...owner } }),
  /** The password opens the file only; it is never stored. */
  file: (upload: UploadBody, owner: Owner = {}) =>
    api<BatchQueued>(`${BASE}/file`, { method: 'POST', body: { ...upload, ...owner } }),
  version: (certificateId: string, versionId: string, siteId?: string | null) =>
    api<BatchQueued>(`${BASE}/version`, {
      method: 'POST',
      body: { certificate_id: certificateId, version_id: versionId, site_id: siteId ?? null },
    }),
  list: (filter: InspectionFilter, limit: number, offset: number) =>
    api<InspectionPage>(BASE, { query: { ...(filter as Query), limit, offset } }),
  get: (id: string) => api<InspectionDetail>(`${BASE}/${encodeURIComponent(id)}`),
  /** The expected chain of one address in the right order (leaf and intermediates), as PEM. */
  fullchain: (id: string, ip: string | null, fallbackName: string) =>
    download(`${BASE}/${encodeURIComponent(id)}/fullchain`, { ip }, fallbackName),
}
