import { useI18n } from 'vue-i18n'

import { ApiError } from '@/api/client'

/** Translate an API error code into a user-facing message. */
export function useApiError(): (error: unknown) => string {
  const i18n = useI18n()

  function lookup(key: string, fallback: string): string {
    return i18n.te(key) ? i18n.t(key) : fallback
  }

  return (error: unknown) => {
    const code = error instanceof ApiError ? error.code : 'unknown'
    const key = `errors.${code}`
    const text = i18n.te(key) ? i18n.t(key) : i18n.t('errors.generic', { code })
    if (!(error instanceof ApiError) || error.items.length === 0) return text
    // List what is wrong: broken password rules, or the policy rules that are too loose.
    const prefix = code === 'password_policy_violation' ? 'passwordRules.violations' : 'policies.fields'
    const items = error.items.map((item) => lookup(`${prefix}.${item}`, item))
    return i18n.t('errors.withItems', {
      message: text,
      items: items.join(i18n.t('common.listSeparator')),
    })
  }
}
