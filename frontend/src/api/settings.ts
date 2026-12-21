import { api } from './client'

export interface SystemSettings {
  trusted_ip_max_per_user: number
  /** Platform default idle logout (1-480 minutes); customers may set their own. */
  session_idle_minutes: number
  require_admin_totp: boolean
  require_admin_trusted_ip: boolean
  /** Record audit.read when the audit log is queried (exports are always recorded). */
  audit_log_read_access: boolean
  /**
   * Mail domains shared by unrelated people (gmail.com…): never an external account source's
   * domain; their users need an account created by an administrator.
   */
  public_email_domains: string[]
  /** Weekly download of the trust stores (M3 WP-1); off for appliances without internet. */
  truststore_auto_update: boolean
  /** Download size cap of one trust store list, in bytes (1–16 MiB). */
  truststore_max_bytes: number
  /** Subdomains an online `*.example.com` target stands for (M3 WP-4a; 1–30 labels). */
  inspection_wildcard_subdomains: string[]
  /** Push (M4 W2-d): minutes before the one automatic retry (5–1440). */
  push_retry_minutes: number
  /** Delayed cleanup (M4-Q09): days after a successful push before older objects go (1–365). */
  push_cleanup_days: number
}

/** Bounds of the push settings (backend SettingsUpdate; M5 WP-2d, F-5). */
export const PUSH_RETRY_MINUTES = { min: 5, max: 1440 } as const
export const PUSH_CLEANUP_DAYS = { min: 1, max: 365 } as const

export const settingsApi = {
  get: () => api<SystemSettings>('/api/settings'),
  update: (changes: Partial<SystemSettings>) =>
    api<SystemSettings>('/api/settings', { method: 'PATCH', body: changes }),
}
