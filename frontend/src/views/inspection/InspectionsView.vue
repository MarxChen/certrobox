<script setup lang="ts">
/**
 * Inspection history (M3 WP-6a): the results the account may read, newest first, with
 * filters kept in the URL. After a batch is sent (several lines or a wildcard) the list opens
 * on that batch only. Refreshes every 2 seconds while anything listed is still pending.
 */
import {
  NAlert,
  NButton,
  NCard,
  NDataTable,
  NDatePicker,
  NForm,
  NFormItem,
  NSelect,
  NSpace,
  NTag,
  useMessage,
  type SelectOption,
} from 'naive-ui'
import { computed, h, onMounted, ref, type VNodeChild } from 'vue'
import { useI18n } from 'vue-i18n'
import { useRouter } from 'vue-router'

import {
  INSPECTION_KINDS,
  INSPECTION_STATUSES,
  VERDICTS,
  inspectionsApi,
  type Inspection,
  type InspectionFilter,
  type InspectionKind,
  type InspectionStatus,
  type Verdict,
} from '@/api/inspections'
import { tenantsApi, type Tenant } from '@/api/tenants'
import ActionButton from '@/components/ActionButton.vue'
import PageHeader from '@/components/PageHeader.vue'
import StatusBadge from '@/components/StatusBadge.vue'
import TableColumnSettings from '@/components/table-columns/TableColumnSettings.vue'
import {
  useTableColumns,
  type TableColumnDef,
} from '@/components/table-columns/useTableColumns'
import { tableLink } from '@/components/TableLink'
import { anyPending, resultBadge, usePoller } from '@/composables/inspections'
import { useApiError } from '@/composables/useApiError'
import { useLabels } from '@/composables/useLabels'
import { useListQuery } from '@/composables/useListQuery'
import { useAuthStore } from '@/stores/auth'

type Filters = {
  kind: string | null
  verdict: string | null
  status: string | null
  from: string | null
  to: string | null
  batch_id: string | null
}

const DEFAULTS: Filters = {
  kind: null,
  verdict: null,
  status: null,
  from: null,
  to: null,
  batch_id: null,
}

const DAY_MS = 24 * 60 * 60 * 1000

const { t } = useI18n()
const router = useRouter()
const message = useMessage()
const auth = useAuthStore()
const describe = useApiError()
const labels = useLabels()

const list = useListQuery<Filters>(DEFAULTS)
const filters = list.filters
const items = ref<Inspection[]>([])
const total = ref(0)
const loading = ref(false)
const error = ref<string | null>(null)
const tenants = ref<Tenant[]>([])

const tenantName = computed(() => new Map(tenants.value.map((x) => [x.id, x.name])))
const manyTenants = computed(() => auth.isPlatform('inspect.read') || tenants.value.length > 1)

function oneOf<T extends string>(value: string | null, allowed: readonly T[]): T | null {
  return value !== null && (allowed as readonly string[]).includes(value) ? (value as T) : null
}

function epoch(value: string | null): number | null {
  const n = Number(value)
  return value !== null && Number.isFinite(n) ? n : null
}

const range = computed<[number, number] | null>({
  get: (): [number, number] | null => {
    const from = epoch(filters.value.from)
    const to = epoch(filters.value.to)
    return from === null || to === null ? null : [from, to]
  },
  set: (value: [number, number] | null) => {
    filters.value.from = value ? String(value[0]) : null
    filters.value.to = value ? String(value[1]) : null
  },
})

/** API filters; the date range covers whole days, the last one included. */
function apiFilter(): InspectionFilter {
  const r = range.value
  return {
    batch_id: filters.value.batch_id,
    kind: oneOf<InspectionKind>(filters.value.kind, INSPECTION_KINDS),
    verdict: oneOf<Verdict>(filters.value.verdict, VERDICTS),
    status: oneOf<InspectionStatus>(filters.value.status, INSPECTION_STATUSES),
    created_after: r ? new Date(r[0]).toISOString() : null,
    created_before: r ? new Date(r[1] + DAY_MS).toISOString() : null,
  }
}

const kindOptions = computed<SelectOption[]>(() =>
  INSPECTION_KINDS.map((k) => ({ label: t(`inspection.kinds.${k}`), value: k })),
)
const verdictOptions = computed<SelectOption[]>(() =>
  VERDICTS.map((v) => ({ label: t(`inspection.verdicts.${v}`), value: v })),
)
const statusOptions = computed<SelectOption[]>(() =>
  INSPECTION_STATUSES.map((s) => ({ label: t(`inspection.statuses.${s}`), value: s })),
)

async function fetchPage(): Promise<boolean> {
  try {
    const page = await inspectionsApi.list(
      apiFilter(),
      list.pageSize.value,
      (list.page.value - 1) * list.pageSize.value,
    )
    items.value = page.items
    total.value = page.total
    error.value = null
  } catch (e) {
    error.value = describe(e)
    return false
  } finally {
    loading.value = false
  }
  return anyPending(items.value)
}

const poller = usePoller(fetchPage)

function load(): void {
  loading.value = true
  poller.start()
}

function search(): void {
  list.page.value = 1
  list.commit()
  load()
}

function clearFilters(): void {
  list.reset()
  list.commit()
  load()
}

function showAll(): void {
  filters.value.batch_id = null
  search()
}

const pagination = computed(() => ({
  page: list.page.value,
  pageSize: list.pageSize.value,
  itemCount: total.value,
  onUpdatePage: (page: number) => {
    list.page.value = page
    list.commit()
    load()
  },
}))

// --- table -----------------------------------------------------------------------------

const NO_WRAP = 'crx-nowrap'

function targetText(row: Inspection): string {
  if (row.kind === 'online') return row.target ?? ''
  // The kind column already says file or library certificate (owner request 2026-12-07 23:46).
  return row.leaf_name ?? t('common.none')
}

function resultCell(row: Inspection): VNodeChild {
  const badge = resultBadge(row)
  return h(StatusBadge, { status: badge.level, label: t(`inspection.${badge.key}`) })
}

function keyPairCell(row: Inspection): VNodeChild {
  if (row.key_pair_result === null) return h('span', { class: 'crx-muted' }, t('common.none'))
  return h(StatusBadge, {
    status: row.key_pair_result === 'match' ? 'valid' : 'critical',
    label: t(`inspection.keyPair.${row.key_pair_result}`),
  })
}

const columnDefs = (): TableColumnDef<Inspection>[] => [
  {
    key: 'created_at',
    title: t('inspection.columns.createdAt'),
    defaultVisible: true,
    defaultWidth: 180,
    pin: 'start',
    ellipsis: true,
    render: (row) =>
      tableLink({ name: 'inspection-result', params: { id: row.id } }, labels.dateTime(row.created_at)),
  },
  {
    key: 'target',
    title: t('inspection.columns.target'),
    defaultVisible: true,
    defaultWidth: 260,
    ellipsis: true,
    render: (row) => h('span', { class: row.kind === 'online' ? 'crx-mono' : '' }, targetText(row)),
  },
  {
    key: 'kind',
    title: t('inspection.columns.kind'),
    defaultVisible: true,
    defaultWidth: 120,
    className: NO_WRAP,
    render: (row) => t(`inspection.kinds.${row.kind}`),
  },
  ...(manyTenants.value
    ? [
        {
          key: 'tenant',
          title: t('inspection.columns.tenant'),
          defaultVisible: true,
          defaultWidth: 160,
          ellipsis: true,
          render: (row: Inspection) =>
            row.tenant_id === null
              ? t('inspection.platformTenant')
              : (tenantName.value.get(row.tenant_id) ?? row.tenant_id),
        } satisfies TableColumnDef<Inspection>,
      ]
    : []),
  {
    key: 'result',
    title: t('inspection.columns.result'),
    defaultVisible: true,
    defaultWidth: 120,
    className: NO_WRAP,
    render: resultCell,
  },
  {
    key: 'key_pair',
    title: t('inspection.columns.keyPair'),
    defaultVisible: false,
    defaultWidth: 130,
    className: NO_WRAP,
    render: keyPairCell,
  },
  {
    key: 'finished_at',
    title: t('inspection.columns.finishedAt'),
    defaultVisible: false,
    defaultWidth: 180,
    ellipsis: true,
    render: (row) => labels.dateTime(row.finished_at),
  },
]

const columnsCtl = useTableColumns<Inspection>('inspections', columnDefs, (e) =>
  message.error(t('preferences.saveFailed', { error: describe(e) })),
)

function openNew(): void {
  void router.push({ name: 'inspection-new' })
}

onMounted(async () => {
  load()
  try {
    tenants.value = await tenantsApi.list()
  } catch {
    // Without a readable tenant list (Site roles) the tenant column shows ids; the list works.
  }
})
</script>

<template>
  <page-header :title="t('inspection.listTitle')">
    <action-button
      v-if="auth.canAny('inspect.run')"
      @click="openNew"
    >
      {{ t('inspection.newInspection') }}
    </action-button>
  </page-header>
  <n-card>
    <n-alert
      v-if="filters.batch_id"
      type="info"
      :show-icon="false"
      class="gap"
    >
      <n-space align="center">
        <span>{{ t('inspection.batchOnly', { n: total }) }}</span>
        <action-button @click="showAll">
          {{ t('inspection.showAll') }}
        </action-button>
      </n-space>
    </n-alert>

    <n-form
      id="inspection-filters"
      inline
      :show-feedback="false"
      :show-label="false"
      class="filters"
      @submit.prevent="search"
    >
      <n-form-item>
        <n-select
          v-model:value="filters.kind"
          :options="kindOptions"
          :placeholder="t('inspection.allKinds')"
          clearable
          class="select"
        />
      </n-form-item>
      <n-form-item>
        <n-select
          v-model:value="filters.verdict"
          :options="verdictOptions"
          :placeholder="t('inspection.allVerdicts')"
          clearable
          class="select"
        />
      </n-form-item>
      <n-form-item>
        <n-select
          v-model:value="filters.status"
          :options="statusOptions"
          :placeholder="t('inspection.allStatuses')"
          clearable
          class="select"
        />
      </n-form-item>
      <n-form-item>
        <n-date-picker
          v-model:value="range"
          type="daterange"
          clearable
          :start-placeholder="t('inspection.createdFrom')"
          :end-placeholder="t('inspection.createdTo')"
        />
      </n-form-item>
    </n-form>

    <n-alert
      v-if="error"
      type="error"
      :show-icon="false"
      class="gap"
    >
      {{ error }}
    </n-alert>
    <!-- Search / clear sit with 欄位 above the table (owner's request 2026-12-13). -->
    <div
      class="crx-table-tools"
      data-testid="table-tools"
    >
      <n-button
        type="primary"
        attr-type="submit"
        form="inspection-filters"
      >
        {{ t('common.search') }}
      </n-button>
      <action-button @click="clearFilters">
        {{ t('common.reset') }}
      </action-button>
      <table-column-settings :controller="columnsCtl" />
      <n-tag
        v-if="anyPending(items)"
        size="small"
        :bordered="false"
        class="tools-tag"
      >
        {{ t('inspection.pending') }}
      </n-tag>
    </div>
    <n-data-table
      remote
      size="small"
      :single-line="true"
      :columns="columnsCtl.tableColumns.value"
      :data="items"
      :loading="loading"
      :row-key="(row: Inspection) => row.id"
      :pagination="pagination"
      :scroll-x="columnsCtl.scrollX.value"
      table-layout="fixed"
      :data-table-key="columnsCtl.tableKey"
    >
      <template #empty>
        {{ t('inspection.empty') }}
      </template>
    </n-data-table>
  </n-card>
</template>

<style scoped>
.tools-tag {
  align-self: center;
}

/* No reserved error line under each filter: rows sit a space-3 apart. */
.filters {
  flex-wrap: wrap;
  row-gap: var(--space-3);
  margin-bottom: var(--space-4);
}

.select {
  width: 160px;
}

.gap {
  margin-bottom: var(--space-3);
}
</style>
