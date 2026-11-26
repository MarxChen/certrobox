import type { TrustedIPInput, TrustedIPList } from './auth'
import { api } from './client'
import type { Role } from '@/auth/permissions'

export interface User {
  id: string
  tenant_id: string | null
  username: string
  email: string | null
  display_name: string | null
  is_active: boolean
  totp_enabled: boolean
  must_change_password: boolean
  can_edit_own_trusted_ips: boolean
  locked_until: string | null
  last_login_at: string | null
  created_at: string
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

export interface UserCreateInput {
  username: string
  password: string
  /** null creates a platform account. */
  tenant_id: string | null
  display_name: string | null
  email: string | null
  can_edit_own_trusted_ips: boolean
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
  create: (body: UserCreateInput) => api<User>('/api/users', { method: 'POST', body }),
  update: (id: string, body: UserUpdateInput) =>
    api<User>(`/api/users/${id}`, { method: 'PATCH', body }),
  remove: (id: string) => api<void>(`/api/users/${id}`, { method: 'DELETE' }),
  resetPassword: (id: string, newPassword: string) =>
    api<void>(`/api/users/${id}/password`, { method: 'POST', body: { new_password: newPassword } }),
  resetTotp: (id: string) => api<void>(`/api/users/${id}/totp/reset`, { method: 'POST' }),
  roles: (id: string) => api<RoleAssignment[]>(`/api/users/${id}/roles`),
  addRole: (id: string, role: Role, siteId: string | null) =>
    api<RoleAssignment>(`/api/users/${id}/roles`, {
      method: 'POST',
      body: { role, site_id: siteId },
    }),
  removeRole: (id: string, assignmentId: string) =>
    api<void>(`/api/users/${id}/roles/${assignmentId}`, { method: 'DELETE' }),
  trustedIps: (id: string) => api<TrustedIPList>(`/api/users/${id}/trusted-ips`),
  replaceTrustedIps: (id: string, entries: TrustedIPInput[], confirmLockout = false) =>
    api<TrustedIPList>(`/api/users/${id}/trusted-ips`, {
      method: 'PUT',
      body: { entries, confirm_lockout: confirmLockout },
    }),
}
