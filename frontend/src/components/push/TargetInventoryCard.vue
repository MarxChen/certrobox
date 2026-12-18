<script setup lang="ts">
/**
 * What the device offers, as last read (M5 WP-2b, W2b-a): the server policies with the
 * certificate each uses, and the SNI entries with the server policies using each SNI
 * configuration (N3). Read-only; "Read from the device" needs `target.manage` (the agent logs in
 * with the target's credential; the API audits it).
 */
import { NAlert, NCard, NDataTable, NText, useMessage } from 'naive-ui'
import { computed, h, onMounted, ref, watch } from 'vue'
import { useI18n } from 'vue-i18n'

import { targetsApi, type ScopeOption, type Target, type TargetInventory } from '@/api/targets'
import ActionButton from '@/components/ActionButton.vue'
import CardHeader from '@/components/CardHeader.vue'
import StatusBadge from '@/components/StatusBadge.vue'
import TableColumnSettings from '@/components/table-columns/TableColumnSettings.vue'
import {
  useTableColumns,
  type TableColumnDef,
} from '@/components/table-columns/useTableColumns'
import { inventoryOptions, scopeKey } from '@/composables/targets'
import { useApiError } from '@/composables/useApiError'
import { useInventoryReadError } from '@/composables/useInventoryReadError'
import { useLabels } from '@/composables/useLabels'

const props = defineProps<{
  target: Target
  canManage: boolean
  /** Changed by the page after it read the device itself (the delete dialog). */
  version?: number
}>()

const i18n = useI18n()
const { t } = i18n
const te = (key: string) => i18n.te(key)
const message = useMessage()
const describe = useApiError()
const describeRead = useInventoryReadError()
const labels = useLabels()

const data = ref<TargetInventory | null>(null)
const loading = ref(false)
const reading = ref(false)
const error = ref<string | null>(null)

const policies = computed(() => inventoryOptions(data.value?.inventory, 'server_policy'))
const snis = computed(() => inventoryOptions(data.value?.inventory, 'sni'))
const none = () => t('common.none')
const list = (names: readonly string[]) =>
  names.length > 0 ? names.join(t('common.listSeparator')) : none()
const unsupportedLabel = (code: string) =>
  te(`bindings.inventory.unsupported.${code}`) ? t(`bindings.inventory.unsupported.${code}`) : code

function status(row: ScopeOption) {
  return row.unsupported
    ? h(StatusBadge, { status: 'unknown', label: unsupportedLabel(row.unsupported) })
    : h(StatusBadge, { status: 'valid', label: t('bindings.inventory.supported') })
}

const policyColumns = (): TableColumnDef<ScopeOption>[] => [
  {
    key: 'policy',
    title: t('bindings.inventory.columns.policy'),
    defaultVisible: true,
    defaultWidth: 200,
    pin: 'start',
    ellipsis: true,
    render: (row) => String(row.scope.policy ?? ''),
  },
  {
    key: 'certificate',
    title: t('bindings.inventory.columns.certificate'),
    defaultVisible: true,
    defaultWidth: 220,
    ellipsis: true,
    render: (row) => row.details.certificate ?? none(),
  },
  {
    key: 'sni',
    title: t('bindings.inventory.columns.policySni'),
    defaultVisible: true,
    defaultWidth: 200,
    ellipsis: true,
    render: (row) => row.details.sni ?? none(),
  },
  {
    key: 'status',
    title: t('bindings.inventory.columns.status'),
    defaultVisible: true,
    defaultWidth: 200,
    render: status,
  },
]

const sniColumns = (): TableColumnDef<ScopeOption>[] => [
  {
    key: 'sni',
    title: t('bindings.inventory.columns.sni'),
    defaultVisible: true,
    defaultWidth: 200,
    pin: 'start',
    ellipsis: true,
    render: (row) => String(row.scope.sni ?? ''),
  },
  {
    key: 'domain',
    title: t('bindings.inventory.columns.domain'),
    defaultVisible: true,
    defaultWidth: 200,
    ellipsis: true,
    render: (row) => String(row.scope.domain ?? ''),
  },
  {
    key: 'certificate',
    title: t('bindings.inventory.columns.certificate'),
    defaultVisible: true,
    defaultWidth: 220,
    ellipsis: true,
    render: (row) => row.details.certificate ?? none(),
  },
  {
    key: 'used_by',
    title: t('bindings.inventory.columns.usedBy'),
    defaultVisible: true,
    defaultWidth: 220,
    ellipsis: true,
    render: (row) =>
      row.used_by.length > 0
        ? list(row.used_by)
        : h(NText, { type: 'warning' }, () => t('bindings.inventory.unused')),
  },
  {
    key: 'status',
    title: t('bindings.inventory.columns.status'),
    defaultVisible: true,
    defaultWidth: 200,
    render: status,
  },
]

const onSaveError = (e: unknown) =>
  message.error(t('preferences.saveFailed', { error: describe(e) }))
const policiesCtl = useTableColumns<ScopeOption>(
  'target_inventory_policies',
  policyColumns,
  onSaveError,
)
const snisCtl = useTableColumns<ScopeOption>('target_inventory_snis', sniColumns, onSaveError)

async function load(): Promise<void> {
  loading.value = true
  try {
    data.value = await targetsApi.inventory(props.target.id)
  } catch (e) {
    error.value = describe(e)
  } finally {
    loading.value = false
  }
}

async function readNow(): Promise<void> {
  reading.value = true
  error.value = null
  try {
    data.value = await targetsApi.readInventory(props.target.id)
    message.success(t('bindings.inventory.readDone'))
  } catch (e) {
    error.value = describeRead(e)
  } finally {
    reading.value = false
  }
}

watch(
  () => props.version,
  () => void load(),
)
onMounted(load)
</script>

<template>
  <n-card>
    <template #header>
      <card-header :title="t('bindings.inventory.title')">
        <action-button
          v-if="canManage && target.credential_set"
          :loading="reading"
          @click="readNow"
        >
          {{ t('bindings.inventory.read') }}
        </action-button>
      </card-header>
    </template>
    <div class="stack-sm">
      <n-text depth="3">
        {{ t('bindings.inventory.intro') }}
        {{
          data?.read_at
            ? t('bindings.inventory.readAt', { time: labels.dateTime(data.read_at) })
            : t('bindings.inventory.never')
        }}
      </n-text>
      <n-alert
        v-if="error"
        type="error"
        :show-icon="false"
      >
        {{ error }}
      </n-alert>
      <n-alert
        v-if="data?.inventory?.truncated"
        type="warning"
        :show-icon="false"
      >
        {{ t('bindings.inventory.truncated') }}
      </n-alert>
      <template v-if="data?.inventory">
        <div class="crx-table-tools">
          <n-text strong>
            {{ t('bindings.inventory.policies') }}
          </n-text>
          <table-column-settings :controller="policiesCtl" />
        </div>
        <n-data-table
          size="small"
          :single-line="true"
          :columns="policiesCtl.tableColumns.value"
          :data="policies"
          :loading="loading || reading"
          :row-key="(row: ScopeOption) => scopeKey(row.scope)"
          :scroll-x="policiesCtl.scrollX.value"
          table-layout="fixed"
          :data-table-key="policiesCtl.tableKey"
        >
          <template #empty>
            {{ t('bindings.inventory.empty') }}
          </template>
        </n-data-table>
        <div class="crx-table-tools">
          <n-text strong>
            {{ t('bindings.inventory.snis') }}
          </n-text>
          <table-column-settings :controller="snisCtl" />
        </div>
        <n-data-table
          size="small"
          :single-line="true"
          :columns="snisCtl.tableColumns.value"
          :data="snis"
          :loading="loading || reading"
          :row-key="(row: ScopeOption) => scopeKey(row.scope)"
          :scroll-x="snisCtl.scrollX.value"
          table-layout="fixed"
          :data-table-key="snisCtl.tableKey"
        >
          <template #empty>
            {{ t('bindings.inventory.empty') }}
          </template>
        </n-data-table>
      </template>
    </div>
  </n-card>
</template>

<style scoped>
.stack-sm {
  display: flex;
  flex-direction: column;
  gap: var(--space-3);
}
</style>
