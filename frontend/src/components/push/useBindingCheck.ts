import { useMessage } from 'naive-ui'
import { h, ref, type Ref } from 'vue'
import { useI18n } from 'vue-i18n'

import { targetsApi, type Binding } from '@/api/targets'
import StatusBadge from '@/components/StatusBadge.vue'
import type { TableColumnDef } from '@/components/table-columns/useTableColumns'
import { CHECK_LEVEL, replaceBinding } from '@/composables/bindingCheck'
import { useApiError } from '@/composables/useApiError'
import { useLabels } from '@/composables/useLabels'
import { usePushLabels } from '@/composables/usePushLabels'

/**
 * The SSL Check columns and "SSL Check now" shared by the two binding tables (target page and
 * certificate detail), M4 WP-4c.
 */
export function useBindingCheck(bindings: Ref<Binding[]>) {
  const i18n = useI18n()
  const { t } = i18n
  const message = useMessage()
  const describe = useApiError()
  const labels = useLabels()
  const pushLabels = usePushLabels()
  const running = ref(new Set<string>())

  function stateValue(row: Binding): string | undefined {
    if (row.check_state === 'unreachable' && row.check_result) {
      return pushLabels.code(row.check_result)
    }
    return undefined
  }

  function addressText(row: Binding): string {
    if (row.confirm) return row.confirm
    return row.check_address
      ? t('bindings.checkAddressDefault', { address: row.check_address })
      : t('bindings.checkAddressNotSet')
  }

  const columns = (): TableColumnDef<Binding>[] => [
    {
      key: 'check_state',
      title: t('bindings.checkState'),
      defaultVisible: true,
      defaultWidth: 170,
      ellipsis: true,
      render: (row) =>
        h(StatusBadge, {
          status: CHECK_LEVEL[row.check_state],
          label: t(`bindings.checkStates.${row.check_state}`),
          value: stateValue(row),
          title: row.checked_at ? labels.dateTime(row.checked_at) : undefined,
        }),
    },
    {
      key: 'confirm',
      title: t('bindings.confirm'),
      defaultVisible: true,
      defaultWidth: 240,
      ellipsis: true,
      render: (row) => addressText(row),
    },
  ]

  async function check(row: Binding): Promise<void> {
    if (running.value.has(row.id)) return
    running.value = new Set([...running.value, row.id])
    try {
      const updated = await targetsApi.checkBinding(row.id)
      bindings.value = replaceBinding(bindings.value, updated)
      const text = t(`bindings.checkStates.${updated.check_state}`)
      if (updated.check_state === 'unreachable') {
        message.warning(t('bindings.checkDone', { state: `${text} · ${stateValue(updated) ?? ''}` }))
      } else {
        message.success(t('bindings.checkDone', { state: text }))
      }
    } catch (e) {
      message.error(describe(e))
    } finally {
      const next = new Set(running.value)
      next.delete(row.id)
      running.value = next
    }
  }

  return { columns, check, running, addressText }
}
