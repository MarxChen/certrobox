import type { Permission, Role } from '@/auth/permissions'

import { api } from './client'
import type { EffectivePasswordPolicy } from './passwordPolicies'

export type LoginStatus = 'ok' | 'totp_required' | 'totp_enrollment_required'
export type Restriction = 'totp_enrollment_required' | 'password_change_required'

export interface LoginResponse {
  status: LoginStatus
  challenge_token: string | null
}

export interface Grant {
  role: Role
  tenant_id: string | null
  site_id: string | null
  /** Permissions this grant gives within its scope. */
  permissions: Permission[]
}

export interface Me {
  id: string
  username: string
  display_name: string | null
  email: string | null
  tenant_id: string | null
  totp_enabled: boolean
  must_change_password: boolean
  can_edit_own_trusted_ips: boolean
  roles: Grant[]
  permissions: string[]
  restriction: Restriction | null
  client_ip: string | null
  preferences: UserPreferences
  /** null for SSO-only accounts and policies without an expiry. */
  password_expires_at: string | null
  /** Inside the policy's reminder window before expiry. */
  password_expiry_reminder: boolean
  /** TOTP is mandatory (password rule or require_admin_totp), so it cannot be switched off. */
  totp_required: boolean
}

export type ThemePreference = 'system' | 'dark' | 'light'
export type TableDensity = 'compact' | 'comfortable'

/** One column of a list: order is the array order. */
export interface TableColumnPref {
  key: string
  /** Shown in the table. */
  visible: boolean
  /** Included in exports; null for lists without an export. */
  export: boolean | null
}

/** Column order, visibility and widths of one list (e.g. "audit_log"). */
export interface TableLayout {
  columns: TableColumnPref[]
  widths: Record<string, number>
}

/** Personal UI preferences, stored on the account. */
export interface UserPreferences {
  theme: ThemePreference
  table_density: TableDensity
  tables: Record<string, TableLayout>
}

/** Partial update; `tables` is merged per list and `null` restores that list's defaults. */
export interface UserPreferencesUpdate {
  theme?: ThemePreference
  table_density?: TableDensity
  tables?: Record<string, TableLayout | null>
}

export interface TotpSetup {
  secret: string
  otpauth_uri: string
}

export interface TrustedIP {
  id: string
  network: string
  note: string | null
  created_at: string
}

export interface TrustedIPList {
  entries: TrustedIP[]
  max_entries: number
  can_edit: boolean
  client_ip: string | null
}

export interface TrustedIPInput {
  network: string
  note: string | null
}

export const authApi = {
  login: (username: string, password: string) =>
    api<LoginResponse>('/api/auth/login', {
      method: 'POST',
      body: { username, password },
      skipAuthRedirect: true,
    }),
  loginTotp: (challengeToken: string, code: string) =>
    api<LoginResponse>('/api/auth/login/totp', {
      method: 'POST',
      body: { challenge_token: challengeToken, code },
      skipAuthRedirect: true,
    }),
  logout: () => api<void>('/api/auth/logout', { method: 'POST', skipAuthRedirect: true }),
  me: () => api<Me>('/api/me', { skipAuthRedirect: true }),
  updatePreferences: (changes: UserPreferencesUpdate) =>
    api<UserPreferences>('/api/me/preferences', { method: 'PATCH', body: changes }),
  passwordPolicy: () => api<EffectivePasswordPolicy>('/api/me/password-policy'),
  changePassword: (currentPassword: string, newPassword: string) =>
    api<void>('/api/me/password', {
      method: 'POST',
      body: { current_password: currentPassword, new_password: newPassword },
    }),
  totpSetup: () => api<TotpSetup>('/api/me/totp/setup', { method: 'POST' }),
  totpConfirm: (code: string) => api<void>('/api/me/totp/confirm', { method: 'POST', body: { code } }),
  totpDisable: (code: string) => api<void>('/api/me/totp/disable', { method: 'POST', body: { code } }),
  trustedIps: () => api<TrustedIPList>('/api/me/trusted-ips'),
  replaceTrustedIps: (entries: TrustedIPInput[], confirmLockout = false) =>
    api<TrustedIPList>('/api/me/trusted-ips', {
      method: 'PUT',
      body: { entries, confirm_lockout: confirmLockout },
    }),
}
