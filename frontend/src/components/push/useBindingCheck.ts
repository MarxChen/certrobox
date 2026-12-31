import { NText, useMessage } from 'naive-ui'
import { computed, h, ref, type Ref } from 'vue'
import { useI18n } from 'vue-i18n'

import { targetsApi, type Binding } from '@/api/targets'
import StatusBadge from '@/components/StatusBadge.vue'
import type { TableColumnDef } from '@/components/table-columns/useTableColumns'
import { CHECK_LEVEL, replaceBinding } from '@/composables/bindingCheck'
import { bindingRows, type BindingRow, type RowCheck } from '@/composables/bindingRows'
import { colonHex, shortHex } from '@/composables/certificateList'
import { SERVER_SSL } from '@/composables/directServices'
import { otherAddress } from '@/composables/serverAddresses'
import { useApiError } from '@/composables/useApiError'
import { useLabels } from '@/composables/useLabels'
import { usePushLabels } from '@/composables/usePushLabels'

/**
 * The rows, the SSL Check columns and "SSL Check now" shared by the two binding tables (target
 * page and certificate detail), M4 WP-4c. FortiADC has a row and a check per virtual server
 * (M5 WP-4m, `bindingRows`).
 */
export function useBindingCheck(bindings: Ref<Binding[]>) {
  const i18n = useI18n()
  const { t } = i18n
  const message = useMessage()
  const describe = useApiError()
  const labels = useLabels()
  const pushLabels = usePushLabels()
  const rows = computed(() => bindingRows(bindings.value))
  /** Keys of the rows being checked. */
  const running = ref(new Set<string>())

  function stateValue(check: RowCheck): string | undefined {
    if (check.check_state === 'unreachable' && check.check_result) {
      return pushLabels.code(check.check_result)
    }
    return undefined
  }

  function addressText({ binding, check }: BindingRow): string {
    // Only the servers behind the device see it (M5 WP-4n).
    if (binding.service === SERVER_SSL) return t('common.none')
    if (check.confirm) return check.confirm
    return check.check_address
      ? t('bindings.checkAddressDefault', { address: check.check_address })
      : t('bindings.checkAddressNotSet')
  }

  const stateBadge = ({ binding, check }: BindingRow) =>
    h(StatusBadge, {
      status: CHECK_LEVEL[check.check_state],
      label:
        binding.service === SERVER_SSL
          ? t('bindings.direct.notApplicable')
          : t(`bindings.checkStates.${check.check_state}`),
      title: check.checked_at ? labels.dateTime(check.checked_at) : undefined,
    })

  const wrapped = (text: string, type?: 'warning') =>
    h('div', { style: { whiteSpace: 'normal', overflowWrap: 'anywhere' } }, [
      h(NText, type ? { type } : { depth: 3 }, () => text),
    ])

  /** Below the state, wrapped instead of being cut: why nothing answered (in the badge until M5
   * WP-4q, where a narrow column cut it), and the address checked when it is not where the device
   * says the virtual server listens, for the state is then about another place (M5 WP-4k). */
  function stateNotes({ server, check }: BindingRow) {
    const reason = stateValue(check)
    const other =
      check.confirm !== null &&
      otherAddress({ listens: server?.address ?? null, text: check.confirm }) !== null
    return [
      reason === undefined ? null : wrapped(reason),
      other ? wrapped(t('bindings.checkedElsewhere', { address: check.confirm }), 'warning') : null,
    ]
  }

  const columns = (): TableColumnDef<BindingRow>[] => [
    {
      key: 'check_state',
      title: t('bindings.checkState'),
      defaultVisible: true,
      defaultWidth: 150,
      render: (row) => [stateBadge(row), ...stateNotes(row)],
    },
    {
      key: 'confirm',
      title: t('bindings.confirm'),
      defaultVisible: true,
      defaultWidth: 240,
      ellipsis: true,
      render: (row) => addressText(row),
    },
    {
      key: 'observed',
      title: t('bindings.observed'),
      defaultVisible: true,
      defaultWidth: 200,
      ellipsis: true,
      render: ({ check }) => {
        if (!check.observed_fingerprint) return t('common.none')
        const full = colonHex(check.observed_fingerprint)
        return h('span', { title: full }, shortHex(full, 23))
      },
    },
    {
      key: 'observed_at',
      title: t('bindings.observedAt'),
      defaultVisible: true,
      defaultWidth: 170,
      ellipsis: true,
      render: ({ check }) => labels.dateTime(check.observed_at),
    },
  ]

  async function check(row: BindingRow): Promise<void> {
    if (running.value.has(row.key)) return
    running.value = new Set([...running.value, row.key])
    try {
      const updated = await targetsApi.checkBinding(row.binding.id, row.check.server)
      bindings.value = replaceBinding(bindings.value, updated)
      const now = rows.value.find((r) => r.key === row.key)?.check
      if (!now) return
      const text = t(`bindings.checkStates.${now.check_state}`)
      if (now.check_state === 'unreachable') {
        message.warning(t('bindings.checkDone', { state: `${text} · ${stateValue(now) ?? ''}` }))
      } else {
        message.success(t('bindings.checkDone', { state: text }))
      }
    } catch (e) {
      message.error(describe(e))
    } finally {
      const next = new Set(running.value)
      next.delete(row.key)
      running.value = next
    }
  }

  return { rows, columns, check, running, addressText }
}
