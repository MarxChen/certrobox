import { useI18n } from 'vue-i18n'

import { ApiError } from '@/api/client'

/** Translate an API error code into a user-facing message. */
export function useApiError(): (error: unknown) => string {
  const i18n = useI18n()
  return (error: unknown) => {
    const code = error instanceof ApiError ? error.code : 'unknown'
    const key = `errors.${code}`
    return i18n.te(key) ? i18n.t(key) : i18n.t('errors.generic', { code })
  }
}
