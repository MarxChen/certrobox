import type { AccountType, IdpType, TrustedIPInput, TrustedIPList } from './auth'
import { api } from './client'
import type { EffectivePasswordPolicy } from './passwordPolicies'
import type { Role } from '@/auth/permissions'

export interface User {
  id: string
  tenant_id: string | null
  /** External accounts have no local password and sign in through an external source. */
  account_type: AccountType
  username: string
  email: string | null
  display_name: string | null
  is_active: boolean
  totp_enabled: boolean
  must_change_password: boolean
  can_edit_own_trusted_ips: boolean
  locked_until: string | null
  last_login_at: string | null
  /** null = inherits the tenant default, then the system default. */
  password_policy_id: string | null
  password_changed_at: string
  created_at: string
}

/** Typed password, or one generated under the account's policy. */
export type PasswordResetInput =
  | { new_password: string; require_password_change: boolean }
  | { generate: true; require_password_change: boolean }

export interface PasswordResetResult {
  /** Only when generated. Shown once; never stored or logged. */
  generated_password: string | null
}

export interface RoleAssignment {
  id: string
  role: Role
  tenant_id: string | null
  site_id: string | null
  created_at: string
}

export interface UserListItem extends User {
  roles: RoleAssignment[]
}

export interface UserFilter {
  tenant_id?: string | null
  /** Only platform accounts. */
  platform?: boolean
  q?: string | null
  is_active?: boolean | null
}

export interface RoleAssignmentInput {
  role: Role
  site_id: string | null
}

/**
 * Local accounts: exactly one of `password` and `generate_password: true`. External accounts:
 * neither, and an email (it binds the account on its first external login).
 */
export interface UserCreateInput {
  username: string
  account_type: AccountType
  password: string | null
  generate_password: boolean
  /** null creates a platform account. */
  tenant_id: string | null
  /** null = inherit the tenant default, then the system default. */
  password_policy_id: string | null
  display_name: string | null
  email: string | null
  can_edit_own_trusted_ips: boolean
  roles: RoleAssignmentInput[]
  /** The account this one copies (same tenant); recorded in the audit log. */
  copied_from: string | null
  /** Copy the source account's trusted IP list. */
  copy_trusted_ips: boolean
}

export interface UserCreated extends User {
  /** Only when generated. Shown once; never stored or logged. */
  generated_password: string | null
}

/** Binding of an external account to an identity at one source. */
export interface UserIdentity {
  id: string
  idp_id: string
  idp_name: string
  idp_type: IdpType
  /** SAML NameID / OIDC sub. */
  subject: string
  email: string | null
  last_login_at: string | null
  created_at: string
}

export interface UserUpdateInput {
  display_name?: string | null
  email?: string | null
  is_active?: boolean
  can_edit_own_trusted_ips?: boolean
}

export const usersApi = {
  list: (filter: UserFilter = {}) =>
    api<UserListItem[]>('/api/users', {
      query: {
        tenant_id: filter.tenant_id,
        platform: filter.platform,
        q: filter.q,
        is_active: filter.is_active === null ? undefined : filter.is_active?.toString(),
      },
    }),
  get: (id: string) => api<User>(`/api/users/${id}`),
  create: (body: UserCreateInput) => api<UserCreated>('/api/users', { method: 'POST', body }),
  /** Lift a lockout: clears the failure count and the lock time. */
  unlock: (id: string) => api<User>(`/api/users/${id}/unlock`, { method: 'POST' }),
  update: (id: string, body: UserUpdateInput) =>
    api<User>(`/api/users/${id}`, { method: 'PATCH', body }),
  remove: (id: string) => api<void>(`/api/users/${id}`, { method: 'DELETE' }),
  resetPassword: (id: string, body: PasswordResetInput) =>
    api<PasswordResetResult>(`/api/users/${id}/password`, { method: 'POST', body }),
  passwordPolicy: (id: string) =>
    api<EffectivePasswordPolicy>(`/api/users/${id}/password-policy`),
  assignPasswordPolicy: (id: string, policyId: string | null, requirePasswordChange: boolean) =>
    api<EffectivePasswordPolicy>(`/api/users/${id}/password-policy`, {
      method: 'PUT',
      body: { policy_id: policyId, require_password_change: requirePasswordChange },
    }),
  resetTotp: (id: string) => api<void>(`/api/users/${id}/totp/reset`, { method: 'POST' }),
  roles: (id: string) => api<RoleAssignment[]>(`/api/users/${id}/roles`),
  addRole: (id: string, role: Role, siteId: string | null) =>
    api<RoleAssignment>(`/api/users/${id}/roles`, {
      method: 'POST',
      body: { role, site_id: siteId },
    }),
  removeRole: (id: string, assignmentId: string) =>
    api<void>(`/api/users/${id}/roles/${assignmentId}`, { method: 'DELETE' }),
  identities: (id: string) => api<UserIdentity[]>(`/api/users/${id}/identities`),
  removeIdentity: (id: string, identityId: string) =>
    api<void>(`/api/users/${id}/identities/${identityId}`, { method: 'DELETE' }),
  trustedIps: (id: string) => api<TrustedIPList>(`/api/users/${id}/trusted-ips`),
  replaceTrustedIps: (id: string, entries: TrustedIPInput[], confirmLockout = false) =>
    api<TrustedIPList>(`/api/users/${id}/trusted-ips`, {
      method: 'PUT',
      body: { entries, confirm_lockout: confirmLockout },
    }),
}
