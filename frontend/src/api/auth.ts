import type { Permission, Role } from '@/auth/permissions'

import { api } from './client'
import type { EffectivePasswordPolicy } from './passwordPolicies'

export type LoginStatus = 'ok' | 'totp_required' | 'totp_enrollment_required'
export type Restriction = 'totp_enrollment_required' | 'password_change_required'

export interface LoginResponse {
  status: LoginStatus
  challenge_token: string | null
  /** SSO only: the same-origin path the login was started from. */
  redirect?: string | null
}

/** Public: whether the login page asks for the identifier first (nothing else is revealed). */
export interface AuthOptions {
  sso_enabled: boolean
}

export type IdpType = 'saml' | 'oidc'

/** An external source offered on the login page. */
export interface IdpChoice {
  idp_id: string
  idp_name: string
  idp_type: IdpType
}

/**
 * What the identifier leads to: the password field, one source, or a choice among the
 * sources of the account's own customer (never another customer's).
 */
export type Discovered =
  | { next: 'password'; idp_id: null; idp_name: null; idp_type: null; idps: null }
  | ({ next: 'sso'; idps: null } & IdpChoice)
  | { next: 'sso_choice'; idp_id: null; idp_name: null; idp_type: null; idps: IdpChoice[] }

export type AccountType = 'local' | 'external'

/** Where the browser goes to sign in through an external source. */
export function ssoStartUrl(idpId: string, loginHint: string | null, redirect: string): string {
  const query = new URLSearchParams()
  if (loginHint) query.set('login_hint', loginHint)
  if (redirect !== '/') query.set('redirect', redirect)
  const qs = query.toString()
  return `/api/auth/sso/${encodeURIComponent(idpId)}/start${qs ? `?${qs}` : ''}`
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
  /**
   * TOTP is mandatory (password rule, require_admin_totp, or the external source the session
   * signed in through), so it cannot be switched off.
   */
  totp_required: boolean
  /** Local (password + TOTP) or external (signs in through an external source). */
  account_type: AccountType
  /** Idle logout in force for this account, in minutes (the server enforces it). */
  session_idle_minutes: number
  /** Where that value comes from: the customer's own setting or the platform default. */
  session_idle_source: 'tenant' | 'platform'
  /** The platform default (shown where a customer has no value of its own). */
  session_idle_platform_minutes: number
}

export type ThemePreference = 'system' | 'dark' | 'light'
export type TableDensity = 'compact' | 'comfortable'
/** How the certificate topology opens: fitted to the view, or at a percentage (20–200) the user
 * set with "set current zoom as default" (M5 WP-2g G-1). */
export type TopologyZoom = 'fit' | number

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
  /** The side menu shows icons only. */
  sidebar_collapsed: boolean
  /** How the certificate topology opens (M5 WP-2f); older accounts may lack it. */
  topology_zoom?: TopologyZoom
  tables: Record<string, TableLayout>
  /** When the notification bell was last opened; set by the server (UI v2 WP-5). */
  notifications_seen_at?: string | null
}

/** Partial update; `tables` is merged per list and `null` restores that list's defaults. */
export interface UserPreferencesUpdate {
  theme?: ThemePreference
  table_density?: TableDensity
  sidebar_collapsed?: boolean
  topology_zoom?: TopologyZoom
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
  options: () => api<AuthOptions>('/api/auth/options', { skipAuthRedirect: true }),
  discover: (identifier: string) =>
    api<Discovered>('/api/auth/discover', {
      method: 'POST',
      body: { identifier },
      skipAuthRedirect: true,
    }),
  /** Finish an SSO login with the one-time ticket from the callback. */
  ssoComplete: (ticket: string) =>
    api<LoginResponse>('/api/auth/sso/complete', {
      method: 'POST',
      body: { ticket },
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
  /**
   * Re-verify before a sensitive action: a TOTP code, or the login password for a local
   * account without TOTP (accepted only by private key download, M2-Q03 C).
   */
  reauth: (proof: { code: string } | { password: string }) =>
    api<void>('/api/auth/reauth', { method: 'POST', body: proof }),
  totpSetup: () =>api<TotpSetup>('/api/me/totp/setup', { method: 'POST' }),
  totpConfirm: (code: string) => api<void>('/api/me/totp/confirm', { method: 'POST', body: { code } }),
  totpDisable: (code: string) => api<void>('/api/me/totp/disable', { method: 'POST', body: { code } }),
  trustedIps: () => api<TrustedIPList>('/api/me/trusted-ips'),
  replaceTrustedIps: (entries: TrustedIPInput[], confirmLockout = false) =>
    api<TrustedIPList>('/api/me/trusted-ips', {
      method: 'PUT',
      body: { entries, confirm_lockout: confirmLockout },
    }),
}
