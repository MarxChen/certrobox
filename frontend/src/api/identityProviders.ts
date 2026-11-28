import type { IdpType } from './auth'
import { api } from './client'
import type { Role } from '@/auth/permissions'

export const IDP_TYPES: readonly IdpType[] = ['saml', 'oidc']
export const DEFAULT_ROLES = ['readonly', 'operator', 'auditor'] as const
export type DefaultRole = (typeof DEFAULT_ROLES)[number]
/** Roles a mapping may grant (tenant roles; never system_admin). */
export const MAPPABLE_ROLES: readonly Role[] = [
  'tenant_admin',
  'site_admin',
  'operator',
  'readonly',
  'auditor',
]

/** Grant `role` when attribute / claim `source` matches `value` (applied on auto-creation). */
export interface RoleMapping {
  source: string
  match: 'equals' | 'contains'
  value: string
  role: Role
  site_id: string | null
}

export interface IdpRedirectUrls {
  entity_id: string | null
  acs_url: string | null
  metadata_url: string | null
  redirect_uri: string | null
}

export interface IdpCertInfo {
  subject: string
  not_after: string
}

export interface SamlConfig {
  idp_entity_id: string | null
  idp_sso_url: string | null
  idp_certs: string[]
  sp_cert: string | null
  name_id_format: string
  email_attribute: string | null
  name_attribute: string | null
}

export interface OidcConfig {
  issuer: string | null
  client_id: string | null
  scopes: string[]
  token_auth_method: 'client_secret_basic' | 'client_secret_post'
  name_claim: string
  hosted_domain: string | null
}

export interface IdentityProvider {
  id: string
  /** null = system level (platform accounts). */
  tenant_id: string | null
  tenant_name: string | null
  type: IdpType
  name: string
  enabled: boolean
  /** Every required setting and secret is present (only then can it be enabled). */
  configured: boolean
  missing: string[]
  config: Partial<SamlConfig & OidcConfig>
  /** Names of the secrets that are set; values are never returned. */
  secrets_set: string[]
  domains: string[]
  auto_create: boolean
  default_role: Role
  role_mappings: RoleMapping[]
  require_totp: boolean
  cert_not_after: string | null
  created_at: string
  updated_at: string
  redirect_urls: IdpRedirectUrls
  login_url: string
  sp_cert: IdpCertInfo | null
  idp_certs: IdpCertInfo[]
  discovery: { fetched_at: string; expires_at: string } | null
}

export interface IdpCreateInput {
  type: IdpType
  name: string
  /** null = system level (platform scope only). */
  tenant_id: string | null
}

export interface IdpUpdateInput {
  name?: string
  enabled?: boolean
  /** Platform scope only. */
  domains?: string[]
  auto_create?: boolean
  default_role?: DefaultRole
  role_mappings?: RoleMapping[]
  require_totp?: boolean
  config?: Partial<SamlConfig & OidcConfig>
  saml_metadata_xml?: string
  /** Write-only; "" removes it. */
  client_secret?: string
}

export interface IdpFilter {
  tenant_id?: string | null
  level?: 'system' | 'tenant' | null
}

export const identityProvidersApi = {
  list: (filter: IdpFilter = {}) =>
    api<IdentityProvider[]>('/api/identity-providers', {
      query: { tenant_id: filter.tenant_id, level: filter.level },
    }),
  get: (id: string) => api<IdentityProvider>(`/api/identity-providers/${id}`),
  create: (body: IdpCreateInput) =>
    api<IdentityProvider>('/api/identity-providers', { method: 'POST', body }),
  update: (id: string, body: IdpUpdateInput) =>
    api<IdentityProvider>(`/api/identity-providers/${id}`, { method: 'PATCH', body }),
  remove: (id: string) => api<void>(`/api/identity-providers/${id}`, { method: 'DELETE' }),
  rotateSpKey: (id: string) =>
    api<IdentityProvider>(`/api/identity-providers/${id}/sp-key/rotate`, { method: 'POST' }),
  refresh: (id: string) =>
    api<IdentityProvider>(`/api/identity-providers/${id}/refresh`, { method: 'POST' }),
}
