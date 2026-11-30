import { useI18n } from 'vue-i18n'

import { ApiError } from '@/api/client'

const MAX_DETAIL = 200
/** Errors whose items are values to show as they are (domains), not codes to translate. */
const LITERAL_ITEMS = new Set(['idp_domain_taken', 'idp_domain_public', 'public_domain_in_use'])

/**
 * Translate an error into a user-facing message.
 *
 * API errors with a known code get their text; unknown codes show the HTTP status and the code
 * ("操作失敗（403 some_code）"), and anything that is not an API error (a script failed to
 * load, a bug) shows its name and message, so a report says what actually happened.
 */
export function useApiError(): (error: unknown) => string {
  const i18n = useI18n()

  function lookup(key: string, fallback: string): string {
    return i18n.te(key) ? i18n.t(key) : fallback
  }

  function unexpected(error: unknown): string {
    const detail =
      error instanceof Error
        ? `${error.name}: ${error.message}`
        : typeof error === 'string'
          ? error
          : 'unknown'
    return i18n.t('errors.unexpected', { detail: detail.slice(0, MAX_DETAIL) })
  }

  return (error: unknown) => {
    if (!(error instanceof ApiError)) return unexpected(error)
    const key = `errors.${error.code}`
    const text = i18n.te(key)
      ? i18n.t(key)
      : i18n.t('errors.generic', { code: `${error.status} ${error.code}` })
    if (error.items.length === 0) return text
    // List what is wrong: broken password rules, or the policy rules that are too loose.
    const prefix =
      error.code === 'password_policy_violation' ? 'passwordRules.violations' : 'policies.fields'
    const items = LITERAL_ITEMS.has(error.code)
      ? error.items
      : error.items.map((item) => lookup(`${prefix}.${item}`, item))
    return i18n.t('errors.withItems', {
      message: text,
      items: items.join(i18n.t('common.listSeparator')),
    })
  }
}
