import { useMessage } from 'naive-ui'
import { useI18n } from 'vue-i18n'

import type { TableDensity, ThemePreference } from '@/api/auth'
import { usePreferencesStore } from '@/stores/preferences'

import { useApiError } from './useApiError'

/** Change a preference; it applies at once, and a failed save to the account is reported. */
export function usePreferenceActions(): {
  setTheme: (value: ThemePreference) => void
  setTableDensity: (value: TableDensity) => void
  setSidebarCollapsed: (value: boolean) => void
} {
  const prefs = usePreferencesStore()
  const message = useMessage()
  const describe = useApiError()
  const { t } = useI18n()

  const report = (error: unknown): void => {
    message.error(t('preferences.saveFailed', { error: describe(error) }))
  }

  return {
    setTheme: (value) => {
      prefs.setTheme(value).catch(report)
    },
    setTableDensity: (value) => {
      prefs.setTableDensity(value).catch(report)
    },
    setSidebarCollapsed: (value) => {
      prefs.setSidebarCollapsed(value).catch(report)
    },
  }
}
