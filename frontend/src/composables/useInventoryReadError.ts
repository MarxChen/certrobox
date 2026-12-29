/**
 * A failed read of what the device offers (M5 WP-2b) in words: a 502 carries the code the
 * agent or the Connector gave, with the Connector's reason when it has one (which request the
 * device refused); anything else reads like any other API error.
 */
import { useI18n } from 'vue-i18n'

import { ApiError } from '@/api/client'
import { useApiError } from '@/composables/useApiError'
import { usePushLabels } from '@/composables/usePushLabels'

export function useInventoryReadError(): (e: unknown) => string {
  const { t } = useI18n()
  const describe = useApiError()
  const pushLabels = usePushLabels()
  return (e: unknown) => {
    if (!(e instanceof ApiError) || e.status !== 502) return describe(e)
    const reason = pushLabels.code(e.code)
    const detail = e.detail?.reason
    return typeof detail === 'string'
      ? t('bindings.inventory.readFailedDetail', { reason, detail })
      : t('bindings.inventory.readFailed', { reason })
  }
}
