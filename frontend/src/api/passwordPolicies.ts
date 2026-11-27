import { api } from './client'

/** Rule values of a policy (also the rules actually enforced for an account). */
export interface PasswordRules {
  min_length: number
  min_upper: number
  min_lower: number
  min_digit: number
  min_symbol: number
  /** 0 = never expires. */
  max_age_days: number
  expiry_reminder_days: number
  /** Recent passwords (current included) that cannot be reused. */
  history_count: number
  lockout_max_failures: number
  lockout_minutes: number
  check_common_passwords: boolean
  /** The password may not contain the username. */
  check_username: boolean
  /** Local accounts must enrol TOTP before they can use the application. */
  require_totp: boolean
}

/** On/off rules (on is the stricter setting). */
export const SWITCH_KEYS = ['check_common_passwords', 'check_username', 'require_totp'] as const
export type SwitchRule = (typeof SWITCH_KEYS)[number]
export type NumberRule = Exclude<keyof PasswordRules, SwitchRule>

export const RULE_KEYS = [
  'min_length',
  'min_upper',
  'min_lower',
  'min_digit',
  'min_symbol',
  'max_age_days',
  'expiry_reminder_days',
  'history_count',
  'lockout_max_failures',
  'lockout_minutes',
  'check_common_passwords',
  'check_username',
  'require_totp',
] as const satisfies readonly (keyof PasswordRules)[]

/** Bounds enforced by the API (app/models/password_policy.py). */
export const RULE_BOUNDS: Record<NumberRule, [number, number]> = {
  min_length: [8, 128],
  min_upper: [0, 32],
  min_lower: [0, 32],
  min_digit: [0, 32],
  min_symbol: [0, 32],
  max_age_days: [0, 3650],
  expiry_reminder_days: [0, 90],
  history_count: [0, 24],
  lockout_max_failures: [1, 100],
  lockout_minutes: [1, 1440],
}

export interface PasswordPolicy extends PasswordRules {
  id: string
  /** null = system level. */
  tenant_id: string | null
  name: string
  description: string | null
  is_default: boolean
  created_at: string
  updated_at: string
  /** Accounts assigned this policy explicitly. */
  user_count: number
  /** Rules looser than the current system default (the stricter value is enforced). */
  looser_than_system_default: string[]
}

export const NAME_MAX = 200
export const DESCRIPTION_MAX = 1000

export interface PasswordPolicyInput extends PasswordRules {
  name: string
  /** "" clears it on update. */
  description: string | null
  tenant_id: string | null
  is_default: boolean
}

export type PasswordPolicyUpdate = Partial<Omit<PasswordPolicyInput, 'tenant_id'>> & {
  /** Every local account this policy governs must change its password. */
  require_password_change?: boolean
}

export type PolicySource = 'user' | 'tenant_default' | 'system_default'

/** What applies to one account; `applies` is false for SSO-only accounts. */
export interface EffectivePasswordPolicy {
  applies: boolean
  policy: PasswordPolicy | null
  source: PolicySource | null
  rules: PasswordRules | null
  password_changed_at: string | null
  password_expires_at: string | null
  password_expiry_reminder: boolean
}

/** The built-in system default's rules (based on NIST SP 800-63B), used to prefill new policies. */
export const DEFAULT_RULES: PasswordRules = {
  min_length: 12,
  min_upper: 0,
  min_lower: 0,
  min_digit: 0,
  min_symbol: 0,
  max_age_days: 0,
  expiry_reminder_days: 0,
  history_count: 0,
  lockout_max_failures: 5,
  lockout_minutes: 15,
  check_common_passwords: true,
  check_username: true,
  require_totp: false,
}

/** The policy an account in `tenantId` inherits: its tenant's default, else the system default. */
export function inheritedDefault(
  policies: readonly PasswordPolicy[],
  tenantId: string | null,
): PasswordPolicy | undefined {
  return (
    (tenantId !== null
      ? policies.find((p) => p.is_default && p.tenant_id === tenantId)
      : undefined) ?? policies.find((p) => p.is_default && p.tenant_id === null)
  )
}

export const passwordPoliciesApi = {
  /** With `tenantId`: that tenant's policies plus the system-level ones. */
  list: (tenantId?: string | null) =>
    api<PasswordPolicy[]>('/api/password-policies', { query: { tenant_id: tenantId } }),
  get: (id: string) => api<PasswordPolicy>(`/api/password-policies/${id}`),
  create: (body: PasswordPolicyInput) =>
    api<PasswordPolicy>('/api/password-policies', { method: 'POST', body }),
  update: (id: string, body: PasswordPolicyUpdate) =>
    api<PasswordPolicy>(`/api/password-policies/${id}`, { method: 'PATCH', body }),
  /** A non-default copy named "<name> (複本)"; omitted tenant = the server's default target. */
  copy: (id: string, tenantId?: string) =>
    api<PasswordPolicy>(`/api/password-policies/${id}/copy`, {
      method: 'POST',
      body: tenantId ? { tenant_id: tenantId } : {},
    }),
  remove: (id: string) => api<void>(`/api/password-policies/${id}`, { method: 'DELETE' }),
}
