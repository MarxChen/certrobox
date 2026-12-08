<script setup lang="ts">
/**
 * Where a certificate is bound (M4 WP-4a): target, service, the version last pushed there and
 * what the device was last seen presenting. Bindings are changed on the target's page.
 */
import { NAlert, NCard, NDataTable, NText, useMessage } from 'naive-ui'
import { h, onMounted, ref } from 'vue'
import { useI18n } from 'vue-i18n'

import type { CertVersion } from '@/api/certificates'
import { targetsApi, type Binding } from '@/api/targets'
import TableColumnSettings from '@/components/table-columns/TableColumnSettings.vue'
import {
  useTableColumns,
  type TableColumnDef,
} from '@/components/table-columns/useTableColumns'
import { tableLink } from '@/components/TableLink'
import { colonHex, shortHex } from '@/composables/certificateList'
import { useApiError } from '@/composables/useApiError'
import { useLabels } from '@/composables/useLabels'

const props = defineProps<{ certificateId: string; versions: readonly CertVersion[] }>()

const i18n = useI18n()
const { t } = i18n
const te = (key: string) => i18n.te(key)
const message = useMessage()
const describe = useApiError()
const labels = useLabels()

const bindings = ref<Binding[]>([])
const loading = ref(false)
const error = ref<string | null>(null)

const serviceLabel = (name: string) =>
  te(`targets.services.${name}`) ? t(`targets.services.${name}`) : name

function versionLabel(id: string | null): string {
  if (id === null) return t('bindings.notPushed')
  const version = props.versions.find((v) => v.id === id)
  return version ? t('bindings.versionNo', { no: version.version_no }) : t('common.none')
}

const columns = (): TableColumnDef<Binding>[] => [
  {
    key: 'target',
    title: t('bindings.target'),
    defaultVisible: true,
    defaultWidth: 200,
    pin: 'start',
    ellipsis: true,
    render: (row) => tableLink({ name: 'target-detail', params: { id: row.target_id } }, row.target_name),
  },
  {
    key: 'kind',
    title: t('targets.kind'),
    defaultVisible: true,
    defaultWidth: 130,
    ellipsis: true,
    render: (row) =>
      te(`targets.kinds.${row.target_kind}`) ? t(`targets.kinds.${row.target_kind}`) : row.target_kind,
  },
  {
    key: 'service',
    title: t('bindings.service'),
    defaultVisible: true,
    defaultWidth: 120,
    ellipsis: true,
    render: (row) => serviceLabel(row.service),
  },
  {
    key: 'version',
    title: t('bindings.currentVersion'),
    defaultVisible: true,
    defaultWidth: 120,
    ellipsis: true,
    render: (row) => versionLabel(row.current_version_id),
  },
  {
    key: 'confirm',
    title: t('bindings.confirm'),
    defaultVisible: false,
    defaultWidth: 240,
    ellipsis: true,
    render: (row) => row.confirm ?? t('bindings.confirmDefault'),
  },
  {
    key: 'observed',
    title: t('bindings.observed'),
    defaultVisible: true,
    defaultWidth: 200,
    ellipsis: true,
    render: (row) =>
      row.observed_fingerprint
        ? h('span', { title: colonHex(row.observed_fingerprint) }, shortHex(colonHex(row.observed_fingerprint), 23))
        : t('common.none'),
  },
  {
    key: 'observed_at',
    title: t('bindings.observedAt'),
    defaultVisible: true,
    defaultWidth: 170,
    ellipsis: true,
    render: (row) => labels.dateTime(row.observed_at),
  },
]

const columnsCtl = useTableColumns<Binding>('certificate_bindings', columns, (e) =>
  message.error(t('preferences.saveFailed', { error: describe(e) })),
)

onMounted(async () => {
  loading.value = true
  try {
    bindings.value = await targetsApi.certificateBindings(props.certificateId)
  } catch (e) {
    error.value = describe(e)
  } finally {
    loading.value = false
  }
})
</script>

<template>
  <n-card :title="t('bindings.title')">
    <n-text
      depth="3"
      class="crx-help intro"
    >
      {{ t('bindings.certificateIntro') }}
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
      :data="bindings"
      :loading="loading"
      :row-key="(row: Binding) => row.id"
      :scroll-x="columnsCtl.scrollX.value"
      table-layout="fixed"
      :data-table-key="columnsCtl.tableKey"
    >
      <template #empty>
        {{ t('bindings.certificateEmpty') }}
      </template>
    </n-data-table>
  </n-card>
</template>

<style scoped>
.intro {
  display: block;
  margin-bottom: var(--space-3);
}

.gap {
  margin-bottom: var(--space-3);
}
</style>
