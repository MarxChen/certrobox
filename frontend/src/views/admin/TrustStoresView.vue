<script setup lang="ts">
/**
 * Trust stores (M3 WP-1): one row per platform with the version in use and the latest update.
 * Everyone with certificate access may look; system administrators may ask for an update now
 * (the worker downloads in the background, so the page polls while an update is pending).
 */
import { NAlert, NCard, NDataTable, NText, useMessage } from 'naive-ui'
import { h, onBeforeUnmount, onMounted, ref } from 'vue'
import { useI18n } from 'vue-i18n'

import { trustStoresApi, type TrustStorePlatform, type TrustStores } from '@/api/trustStores'
import PageHeader from '@/components/PageHeader.vue'
import StatusBadge from '@/components/StatusBadge.vue'
import TableColumnSettings from '@/components/table-columns/TableColumnSettings.vue'
import {
  useTableColumns,
  type TableColumnDef,
} from '@/components/table-columns/useTableColumns'
import { tableLink } from '@/components/TableLink'
import { tableButton } from '@/components/tableButton'
import { useApiError } from '@/composables/useApiError'
import { useLabels } from '@/composables/useLabels'
import { anyPending, updateState } from '@/composables/trustStores'

const POLL_MS = 3000

const i18n = useI18n()
const { t } = i18n
const message = useMessage()
const describe = useApiError()
const labels = useLabels()

const data = ref<TrustStores | null>(null)
const loading = ref(false)
const error = ref<string | null>(null)
let timer: ReturnType<typeof setTimeout> | null = null

/** `polling`: the page refreshing itself, which is not user activity (idle logout). */
async function load(polling = false): Promise<void> {
  loading.value = data.value === null
  try {
    data.value = await trustStoresApi.list(polling)
    error.value = null
  } catch (e) {
    error.value = describe(e)
  } finally {
    loading.value = false
  }
  schedule()
}

function schedule(): void {
  if (timer !== null) clearTimeout(timer)
  timer = data.value && anyPending(data.value.platforms) ? setTimeout(() => void load(true), POLL_MS) : null
}

async function refresh(row: TrustStorePlatform): Promise<void> {
  try {
    await trustStoresApi.refresh(row.platform)
    message.success(t('trustStores.refreshQueued', { name: t(`trustStores.platforms.${row.platform}`) }))
  } catch (e) {
    message.error(describe(e))
  }
  await load()
}

const NO_WRAP = 'crx-nowrap'

function none() {
  return h('span', { class: 'crx-muted' }, t('common.none'))
}

function stateCell(row: TrustStorePlatform) {
  const state = updateState(row)
  const label = t(`trustStores.state.${state.key}`)
  const children = [h(StatusBadge, { status: state.level, label })]
  if (state.key === 'failed' && row.last_error_code) {
    children.push(
      h('span', { class: 'crx-muted error-code' }, describeCode(row.last_error_code)),
    )
  }
  return h('span', { class: 'state' }, children)
}

function describeCode(code: string): string {
  const key = `errors.${code}`
  return i18n.te(key) ? t(key) : code
}

const columnDefs = (): TableColumnDef<TrustStorePlatform>[] => [
  {
    key: 'platform',
    title: t('trustStores.platform'),
    defaultVisible: true,
    defaultWidth: 180,
    pin: 'start',
    ellipsis: true,
    render: (row) =>
      tableLink(
        { name: 'trust-store-detail', params: { platform: row.platform } },
        t(`trustStores.platforms.${row.platform}`),
      ),
  },
  {
    key: 'root_count',
    title: t('trustStores.rootCount'),
    defaultVisible: true,
    defaultWidth: 110,
    className: NO_WRAP,
    render: (row) => (row.active ? String(row.active.root_count) : none()),
  },
  {
    key: 'version_time',
    title: t('trustStores.versionTime'),
    defaultVisible: true,
    defaultWidth: 170,
    ellipsis: true,
    render: (row) => (row.active ? labels.dateTime(row.active.created_at) : none()),
  },
  {
    key: 'source',
    title: t('trustStores.source'),
    defaultVisible: true,
    defaultWidth: 110,
    className: NO_WRAP,
    render: (row) => (row.active ? t(`trustStores.sources.${row.active.source}`) : none()),
  },
  {
    key: 'state',
    title: t('trustStores.lastUpdate'),
    defaultVisible: true,
    defaultWidth: 220,
    ellipsis: true,
    render: stateCell,
  },
  {
    key: 'last_checked_at',
    title: t('trustStores.lastChecked'),
    defaultVisible: true,
    defaultWidth: 170,
    ellipsis: true,
    render: (row) => (row.last_checked_at ? labels.dateTime(row.last_checked_at) : none()),
  },
  {
    key: 'version_count',
    title: t('trustStores.versionCount'),
    defaultVisible: false,
    defaultWidth: 110,
    className: NO_WRAP,
    render: (row) => String(row.version_count),
  },
  {
    key: 'actions',
    title: t('common.actions'),
    defaultVisible: true,
    defaultWidth: 120,
    pin: 'end',
    className: NO_WRAP,
    render: (row) =>
      data.value?.can_manage && !row.refresh_pending
        ? tableButton(t('trustStores.refresh'), () => void refresh(row), {
            ariaLabel: t('trustStores.refreshLabel', {
              name: t(`trustStores.platforms.${row.platform}`),
            }),
          })
        : none(),
  },
]

const columnsCtl = useTableColumns<TrustStorePlatform>('trust_stores', columnDefs, (e) =>
  message.error(t('preferences.saveFailed', { error: describe(e) })),
)

onMounted(() => load())
onBeforeUnmount(() => {
  if (timer !== null) clearTimeout(timer)
})
</script>

<template>
  <page-header :title="t('trustStores.title')" />
  <n-card>
    <n-text
      depth="3"
      class="crx-help intro"
    >
      {{ t('trustStores.intro') }}
    </n-text>
    <n-text
      v-if="data"
      depth="3"
      class="crx-help intro"
    >
      {{ data.auto_update ? t('trustStores.autoUpdateOn') : t('trustStores.autoUpdateOff') }}
    </n-text>
    <n-alert
      v-if="error"
      type="error"
      :show-icon="false"
      class="gap"
    >
      {{ error }}
    </n-alert>
    <div class="crx-table-tools">
      <table-column-settings :controller="columnsCtl" />
    </div>
    <n-data-table
      size="small"
      :single-line="true"
      :columns="columnsCtl.tableColumns.value"
      :data="data?.platforms ?? []"
      :loading="loading"
      :row-key="(row: TrustStorePlatform) => row.platform"
      :scroll-x="columnsCtl.scrollX.value"
      table-layout="fixed"
      :data-table-key="columnsCtl.tableKey"
    />
  </n-card>
</template>

<style scoped>
.intro {
  display: block;
  margin-bottom: var(--space-2);
}

.gap {
  margin-bottom: var(--space-3);
}

.state {
  display: inline-flex;
  align-items: center;
  gap: var(--space-2);
}

.error-code {
  overflow: hidden;
  text-overflow: ellipsis;
}
</style>
