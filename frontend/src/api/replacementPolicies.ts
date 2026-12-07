/**
 * Replacement policies (M3 WP-5 API, WP-6b page): "the new intermediate replaces the old one".
 * Reading needs `inspect.read`; changes need `policy.manage` (platform policies: system
 * administrators only). Certificates are sent one per item, PEM or DER, base64-encoded.
 */
import { api } from './client'

export interface PolicyCert {
  sha256: string
  subject: string
  issuer: string
  not_before: string
  not_after: string
  pem: string
}

export interface ReplacementPolicy {
  id: string
  /** null: a platform policy, applied to every tenant's inspections. */
  tenant_id: string | null
  name: string
  description: string | null
  enabled: boolean
  new_intermediates: PolicyCert[]
  old_intermediates: PolicyCert[]
  /** The chain above the leaf, the new intermediate first; null when not checked. */
  expected_chain: PolicyCert[] | null
  issued_after: string | null
  created_by: string | null
  created_at: string
  updated_at: string
}

export interface PolicyCreate {
  /** Omitted: the caller's only tenant; for a system administrator, a platform policy. */
  tenant_id?: string | null
  name: string
  description?: string | null
  enabled?: boolean
  new_intermediates: string[]
  old_intermediates?: string[]
  expected_chain?: string[] | null
  issued_after?: string | null
}

export interface PolicyUpdate {
  name?: string
  description?: string | null
  enabled?: boolean
  new_intermediates?: string[]
  old_intermediates?: string[]
  /** [] removes the chain check. */
  expected_chain?: string[]
  issued_after?: string | null
  clear_issued_after?: boolean
}

/** Error codes of a certificate field, with `field` and `index` in the error detail. */
export const POLICY_CERT_ERRORS = [
  'policy_certificate_invalid',
  'policy_certificate_not_ca',
  'policy_private_key_not_allowed',
] as const

const BASE = '/api/replacement-policies'

export const replacementPoliciesApi = {
  list: () => api<ReplacementPolicy[]>(BASE),
  get: (id: string) => api<ReplacementPolicy>(`${BASE}/${encodeURIComponent(id)}`),
  create: (body: PolicyCreate) => api<ReplacementPolicy>(BASE, { method: 'POST', body }),
  update: (id: string, body: PolicyUpdate) =>
    api<ReplacementPolicy>(`${BASE}/${encodeURIComponent(id)}`, { method: 'PATCH', body }),
  remove: (id: string) => api<void>(`${BASE}/${encodeURIComponent(id)}`, { method: 'DELETE' }),
}
