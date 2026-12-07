/**
 * The replacement policy form (M3 WP-6b), kept out of the page so it can be tested: PEM text
 * in, one base64 item per certificate out, and the API's field errors back to the form.
 */
import { ApiError } from '@/api/client'
import {
  POLICY_CERT_ERRORS,
  type PolicyCert,
  type PolicyCreate,
  type PolicyUpdate,
  type ReplacementPolicy,
} from '@/api/replacementPolicies'

export type CertField = 'new_intermediates' | 'old_intermediates' | 'expected_chain'
export const CERT_FIELDS: readonly CertField[] = [
  'new_intermediates',
  'old_intermediates',
  'expected_chain',
]

export interface PolicyForm {
  name: string
  description: string
  enabled: boolean
  /** PEM text, one or more certificates each. */
  new_intermediates: string
  old_intermediates: string
  expected_chain: string
  /** Milliseconds, as the date picker gives it; null: no issue date check. */
  issued_after: number | null
}

const BLOCK = /-----BEGIN ([A-Z0-9 ]+)-----[\s\S]*?-----END \1-----/g

/**
 * Each PEM block of the text as one base64 item (the API takes one certificate per item and
 * refuses keys itself). Text without any block is sent as it is, so the API can say why.
 */
export function pemItems(text: string): string[] {
  const trimmed = text.trim()
  if (!trimmed) return []
  const blocks = trimmed.match(BLOCK) ?? [trimmed]
  return blocks.map((b) => btoa(b))
}

export function pemText(certs: readonly PolicyCert[] | null): string {
  return (certs ?? []).map((c) => c.pem.trim()).join('\n')
}

export function emptyForm(): PolicyForm {
  return {
    name: '',
    description: '',
    enabled: true,
    new_intermediates: '',
    old_intermediates: '',
    expected_chain: '',
    issued_after: null,
  }
}

export function formFrom(policy: ReplacementPolicy): PolicyForm {
  return {
    name: policy.name,
    description: policy.description ?? '',
    enabled: policy.enabled,
    new_intermediates: pemText(policy.new_intermediates),
    old_intermediates: pemText(policy.old_intermediates),
    expected_chain: pemText(policy.expected_chain),
    issued_after: policy.issued_after ? Date.parse(policy.issued_after) : null,
  }
}

function iso(ms: number | null): string | null {
  return ms === null ? null : new Date(ms).toISOString()
}

/** `tenantId` null with platform scope: a platform policy. */
export function createBody(form: PolicyForm, tenantId: string | null): PolicyCreate {
  const chain = pemItems(form.expected_chain)
  return {
    tenant_id: tenantId,
    name: form.name.trim(),
    description: form.description.trim() || null,
    enabled: form.enabled,
    new_intermediates: pemItems(form.new_intermediates),
    old_intermediates: pemItems(form.old_intermediates),
    expected_chain: chain.length ? chain : null,
    issued_after: iso(form.issued_after),
  }
}

/** Every field is sent: an emptied chain or date removes that check. */
export function updateBody(form: PolicyForm): PolicyUpdate {
  return {
    name: form.name.trim(),
    description: form.description.trim() || null,
    enabled: form.enabled,
    new_intermediates: pemItems(form.new_intermediates),
    old_intermediates: pemItems(form.old_intermediates),
    expected_chain: pemItems(form.expected_chain),
    ...(form.issued_after === null
      ? { clear_issued_after: true }
      : { issued_after: iso(form.issued_after) }),
  }
}

export interface CertFieldError {
  field: CertField
  /** 0-based position of the certificate in that field. */
  index: number
  code: (typeof POLICY_CERT_ERRORS)[number]
}

/** The certificate the API refused, when the error names one. */
export function certFieldError(error: unknown): CertFieldError | null {
  if (!(error instanceof ApiError) || !error.detail) return null
  const { field, index } = error.detail
  const code = error.code as CertFieldError['code']
  if (!(POLICY_CERT_ERRORS as readonly string[]).includes(code)) return null
  if (!(CERT_FIELDS as readonly unknown[]).includes(field) || typeof index !== 'number') return null
  return { field: field as CertField, index, code }
}

/** Ready to send: a name and at least one new intermediate. */
export function formReady(form: PolicyForm): boolean {
  return form.name.trim().length > 0 && pemItems(form.new_intermediates).length > 0
}
