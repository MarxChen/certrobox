import { api } from './client'

export interface SystemSettings {
  trusted_ip_max_per_user: number
  require_admin_totp: boolean
  require_admin_trusted_ip: boolean
  /** Record audit.read when the audit log is queried (exports are always recorded). */
  audit_log_read_access: boolean
}

export const settingsApi = {
  get: () => api<SystemSettings>('/api/settings'),
  update: (changes: Partial<SystemSettings>) =>
    api<SystemSettings>('/api/settings', { method: 'PATCH', body: changes }),
}
