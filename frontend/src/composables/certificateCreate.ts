/**
 * Logic of the certificate import, self-signed and CSR screens (M2 WP-7b), kept out of the
 * components so it can be tested without mounting them.
 */
import type {
  CertVersion,
  Finding,
  FindingSeverity,
  ImportOptions,
  IssueSpec,
  KeyAlgorithm,
  SanInput,
  SelfSignedSpec,
  SubjectInput,
  UploadBody,
} from '@/api/certificates'
import { FINDING_SEVERITIES } from '@/api/certificates'
import { ApiError } from '@/api/client'
import type { StatusLevel } from '@/components/status'
import { useI18n } from 'vue-i18n'

import { dnAttribute } from './certificateList'
import { useApiError } from './useApiError'

/**
 * useApiError with the certificate texts first: some codes read differently here (the vault
 * message of the shared table speaks of two-step verification).
 */
export function useCertError(): (error: unknown) => string {
  const i18n = useI18n()
  const describe = useApiError()
  return (error: unknown) => {
    if (error instanceof ApiError) {
      const key = `certs.errors.${error.code}`
      if (i18n.te(key)) return i18n.t(key)
    }
    return describe(error)
  }
}

/** What the create screen makes; also the route that opens it. */
export type CreateKind = 'import' | 'self_signed' | 'csr'
export const CREATE_ROUTES: Record<CreateKind, string> = {
  import: 'certificate-import',
  self_signed: 'certificate-self-signed',
  csr: 'certificate-csr',
}

/**
 * Severity of a finding as a status badge: a rejection makes the certificate unusable
 * (red, DS "憑證無效"), a warning needs a look (yellow), information is neutral (grey).
 */
export const SEVERITY_BADGE: Record<FindingSeverity, StatusLevel> = {
  reject: 'critical',
  warning: 'soon',
  info: 'unknown',
}

/** Rejections first, then warnings, then information; the API order within each. */
export function sortFindings(findings: readonly Finding[]): Finding[] {
  const rank = (f: Finding) => FINDING_SEVERITIES.indexOf(f.severity)
  return findings
    .map((f, i) => [f, i] as const)
    .sort(([a, i], [b, j]) => rank(a) - rank(b) || i - j)
    .map(([f]) => f)
}

function isFinding(value: unknown): value is Finding {
  if (!value || typeof value !== 'object') return false
  const v = value as Record<string, unknown>
  return (
    typeof v.code === 'string' &&
    (FINDING_SEVERITIES as readonly unknown[]).includes(v.severity) &&
    (v.fingerprint === null || typeof v.fingerprint === 'string') &&
    !!v.detail &&
    typeof v.detail === 'object' &&
    !Array.isArray(v.detail)
  )
}

/**
 * The findings of a rejected import (`422 certificate_rejected`), or of a file inspection
 * whose file could not be read (`422 inspection_file_rejected`, same findings), else null.
 */
export function rejectedFindings(error: unknown, code = 'certificate_rejected'): Finding[] | null {
  if (!(error instanceof ApiError) || error.code !== code) return null
  const list = error.detail?.findings
  return Array.isArray(list) ? list.filter(isFinding) : []
}

/** i18n key below `certs.findings` for a finding (a cross certificate has two texts). */
export function findingKey(finding: Finding): string {
  if (finding.code === 'cross_certificate' && finding.detail.selected === true) {
    return 'cross_certificate_selected'
  }
  return finding.code
}

/** i18n parameters of a finding: file positions count from 1, dates are formatted. */
export function findingParams(
  finding: Finding,
  formatDate: (iso: string) => string,
): Record<string, string | number> {
  const params: Record<string, string | number> = {}
  for (const [key, value] of Object.entries(finding.detail)) {
    if (typeof value === 'boolean') continue
    if (key === 'file' && typeof value === 'number') params[key] = value + 1
    else if ((key === 'not_after' || key === 'not_before') && typeof value === 'string') {
      params[key] = formatDate(value)
    } else params[key] = value
  }
  return params
}

// --- upload ---------------------------------------------------------------------------------

/** File types the import understands (PEM, DER, PKCS#7, PKCS#12, keys). */
export const IMPORT_ACCEPT = '.pem,.crt,.cer,.der,.key,.p7b,.p7c,.pfx,.p12'

function reject(code: string, detail: Finding['detail'] = {}): Finding {
  return { code, severity: 'reject', fingerprint: null, detail }
}

/**
 * The limits the API applies before parsing (M2-Q23 settings), checked before reading the
 * files so a too-large selection fails at once; the API checks again.
 */
export function checkUpload(
  sizes: readonly number[],
  passwordLength: number,
  options: ImportOptions | null,
): Finding | null {
  if (sizes.length === 0) return reject('empty_import')
  if (!options) return null
  if (sizes.length > options.max_files) return reject('too_many_files', { limit: options.max_files })
  const total = sizes.reduce((sum, n) => sum + n, 0)
  if (total > options.max_bytes) return reject('import_too_large', { limit: options.max_bytes })
  if (passwordLength > options.password_max_length) {
    return reject('password_too_long', { limit: options.password_max_length })
  }
  return null
}

const CHUNK = 0x8000

/** Base64 of raw bytes (chunked: one spread of a large array would overflow the stack). */
export function bytesToBase64(bytes: Uint8Array): string {
  let binary = ''
  for (let i = 0; i < bytes.length; i += CHUNK) {
    binary += String.fromCharCode(...bytes.subarray(i, i + CHUNK))
  }
  return btoa(binary)
}

export async function fileToBase64(file: Blob): Promise<string> {
  return bytesToBase64(new Uint8Array(await file.arrayBuffer()))
}

/** The request body of an import; an empty password is left out. */
export async function uploadBody(files: readonly Blob[], password: string): Promise<UploadBody> {
  const data = await Promise.all(files.map(fileToBase64))
  const body: UploadBody = { files: data.map((d) => ({ data: d })) }
  if (password) body.password = password
  return body
}

/** Same file chosen twice (name, size and date) is kept once. */
export function mergeFiles(current: readonly File[], added: readonly File[]): File[] {
  const key = (f: File) => `${f.name}\u0000${f.size}\u0000${f.lastModified}`
  const seen = new Set(current.map(key))
  const result = [...current]
  for (const file of added) {
    if (seen.has(key(file))) continue
    seen.add(key(file))
    result.push(file)
  }
  return result
}

// --- self-signed and CSR --------------------------------------------------------------------

export const VALIDITY_MIN_DAYS = 1
export const VALIDITY_MAX_DAYS = 825
export const VALIDITY_DEFAULT_DAYS = 365

export const SUBJECT_FIELDS = ['cn', 'o', 'ou', 'l', 'st', 'c'] as const
export type SubjectField = (typeof SUBJECT_FIELDS)[number]
/** RFC 5280 upper bounds, as app.certs.issue checks them. */
export const SUBJECT_MAX: Record<SubjectField, number> = {
  cn: 64,
  o: 64,
  ou: 64,
  l: 128,
  st: 128,
  c: 2,
}

/** Form state of a self-signed certificate or a CSR. SAN: one name per line. */
export interface IssueForm extends Record<SubjectField, string> {
  algorithm: KeyAlgorithm
  san: string
  /** Null while the number field is cleared. */
  validityDays: number | null
  clientAuth: boolean
}

export function emptyIssueForm(): IssueForm {
  return {
    algorithm: 'rsa2048',
    cn: '',
    o: '',
    ou: '',
    l: '',
    st: '',
    c: '',
    san: '',
    validityDays: VALIDITY_DEFAULT_DAYS,
    clientAuth: false,
  }
}

/** A renewal starts from the current version's subject and names. */
export function issueFormFrom(version: CertVersion | null): IssueForm {
  const form = emptyIssueForm()
  if (!version) return form
  for (const field of SUBJECT_FIELDS) {
    form[field] = dnAttribute(version.subject_dn, field) ?? ''
  }
  form.san = version.san
    .filter((e) => e.type === 'dns' || e.type === 'ip')
    .map((e) => e.value)
    .join('\n')
  return form
}

const IPV4 = /^\d{1,3}(?:\.\d{1,3}){3}$/

/**
 * SAN entries from the text area: one per line (commas and spaces also separate), IP
 * addresses recognised by their form, duplicates dropped. The API validates each name.
 */
export function parseSan(text: string): SanInput[] {
  const seen = new Set<string>()
  const result: SanInput[] = []
  for (const raw of text.split(/[\s,]+/)) {
    const value = raw.trim()
    if (!value) continue
    const type = IPV4.test(value) || value.includes(':') ? 'ip' : 'dns'
    const key = `${type}:${type === 'dns' ? value.toLowerCase() : value}`
    if (seen.has(key)) continue
    seen.add(key)
    result.push({ type, value })
  }
  return result
}

function subjectOf(form: IssueForm): SubjectInput {
  const subject: SubjectInput = {}
  for (const field of SUBJECT_FIELDS) {
    const value = form[field].trim()
    // The country is two capital letters (ISO 3166); "tw" is accepted as "TW".
    if (value) subject[field] = field === 'c' ? value.toUpperCase() : value
  }
  return subject
}

export function issueSpec(form: IssueForm): IssueSpec {
  return { algorithm: form.algorithm, subject: subjectOf(form), san: parseSan(form.san) }
}

export function selfSignedSpec(form: IssueForm): SelfSignedSpec {
  return {
    ...issueSpec(form),
    validity_days: form.validityDays ?? VALIDITY_DEFAULT_DAYS,
    eku: form.clientAuth ? ['server_auth', 'client_auth'] : ['server_auth'],
  }
}

/** Enough to send: at least one SAN, and a validity in range for a certificate. */
export function issueFormReady(form: IssueForm, certificate: boolean): boolean {
  if (parseSan(form.san).length === 0) return false
  if (!certificate) return true
  const days = form.validityDays
  return (
    days !== null &&
    Number.isInteger(days) &&
    days >= VALIDITY_MIN_DAYS &&
    days <= VALIDITY_MAX_DAYS
  )
}
