<script setup lang="ts">
/**
 * The push history (M4 WP-4b): newest first, one page at a time. Used by the history page and,
 * filtered, by the target and certificate pages (same table preferences). The result badge
 * follows M4-Q06.
 */
import { NDataTable, useMessage } from 'naive-ui'
import { computed, h, onMounted, ref, watch } from 'vue'
import { useI18n } from 'vue-i18n'

import { pushApi, type PushJob, type PushJobFilter } from '@/api/pushJobs'
import StatusBadge from '@/components/StatusBadge.vue'
import TableColumnSettings from '@/components/table-columns/TableColumnSettings.vue'
import {
  useTableColumns,
  type TableColumnDef,
} from '@/components/table-columns/useTableColumns'
import { tableLink } from '@/components/TableLink'
import { jobLevel } from '@/composables/pushJobs'
import { useApiError } from '@/composables/useApiError'
import { useLabels } from '@/composables/useLabels'
import { usePushLabels } from '@/composables/usePushLabels'

const props = withDefaults(
  defineProps<{
    filter?: PushJobFilter
    pageSize?: number
  }>(),
  { filter: () => ({}), pageSize: 20 },
)
const emit = defineEmits<{ error: [message: string | null] }>()

const { t } = useI18n()
const message = useMessage()
const describe = useApiError()
const labels = useLabels()
const pushLabels = usePushLabels()

const jobs = ref<PushJob[]>([])
const total = ref(0)
const page = ref(1)
const loading = ref(false)

async function load(): Promise<void> {
  loading.value = true
  try {
    const result = await pushApi.list(props.filter, props.pageSize, (page.value - 1) * props.pageSize)
    jobs.value = result.items
    total.value = result.total
    emit('error', null)
  } catch (e) {
    emit('error', describe(e))
  } finally {
    loading.value = false
  }
}

watch(
  () => JSON.stringify(props.filter),
  () => {
    page.value = 1
    void load()
  },
)

const pagination = computed(() => ({
  page: page.value,
  pageSize: props.pageSize,
  itemCount: total.value,
  onUpdatePage: (next: number) => {
    page.value = next
    void load()
  },
}))

function result(row: PushJob) {
  const label = row.status === 'done' && row.outcome ? pushLabels.outcome(row.outcome) : pushLabels.status(row.status)
  return h(StatusBadge, { status: jobLevel(row), label })
}

const columns = (): TableColumnDef<PushJob>[] => [
  {
    key: 'created',
    title: t('push.columns.created'),
    defaultVisible: true,
    defaultWidth: 170,
    pin: 'start',
    ellipsis: true,
    render: (row) =>
      tableLink({ name: 'push-job-detail', params: { id: row.id } }, labels.dateTime(row.created_at)),
  },
  {
    key: 'result',
    title: t('push.columns.result'),
    defaultVisible: true,
    defaultWidth: 160,
    render: result,
  },
  {
    key: 'target',
    title: t('push.columns.target'),
    defaultVisible: true,
    defaultWidth: 170,
    ellipsis: true,
    render: (row) => tableLink({ name: 'target-detail', params: { id: row.target_id } }, row.target_name),
  },
  {
    key: 'service',
    title: t('bindings.service'),
    defaultVisible: true,
    defaultWidth: 110,
    ellipsis: true,
    render: (row) => pushLabels.scoped(row.service, row.scope),
  },
  {
    key: 'certificate',
    title: t('bindings.certificate'),
    defaultVisible: true,
    defaultWidth: 170,
    ellipsis: true,
    render: (row) =>
      tableLink(
        { name: 'certificate-detail', params: { id: row.certificate_id } },
        row.certificate_name ?? row.certificate_id,
      ),
  },
  {
    key: 'version',
    title: t('push.columns.version'),
    defaultVisible: true,
    defaultWidth: 80,
    render: (row) => (row.version_no === null ? t('common.none') : String(row.version_no)),
  },
  {
    key: 'type',
    title: t('push.columns.type'),
    defaultVisible: true,
    defaultWidth: 90,
    render: (row) => pushLabels.jobType(row.job_type),
  },
  {
    key: 'trigger',
    title: t('push.columns.trigger'),
    defaultVisible: false,
    defaultWidth: 100,
    render: (row) => pushLabels.trigger(row.trigger),
  },
  {
    key: 'code',
    title: t('push.columns.code'),
    defaultVisible: true,
    defaultWidth: 220,
    ellipsis: true,
    render: (row) => (row.code ? pushLabels.code(row.code) : ''),
  },
  {
    key: 'finished',
    title: t('push.columns.finished'),
    defaultVisible: false,
    defaultWidth: 170,
    ellipsis: true,
    render: (row) => labels.dateTime(row.finished_at),
  },
]

const columnsCtl = useTableColumns<PushJob>('push_jobs', columns, (e) =>
  message.error(t('preferences.saveFailed', { error: describe(e) })),
)

defineExpose({ reload: load })

onMounted(load)
</script>

<template>
  <div class="crx-table-tools">
    <table-column-settings :controller="columnsCtl" />
  </div>
  <n-data-table
    remote
    size="small"
    :single-line="true"
    :columns="columnsCtl.tableColumns.value"
    :data="jobs"
    :loading="loading"
    :pagination="pagination"
    :row-key="(row: PushJob) => row.id"
    :scroll-x="columnsCtl.scrollX.value"
    table-layout="fixed"
    :data-table-key="columnsCtl.tableKey"
  >
    <template #empty>
      {{ t('push.empty') }}
    </template>
  </n-data-table>
</template>
