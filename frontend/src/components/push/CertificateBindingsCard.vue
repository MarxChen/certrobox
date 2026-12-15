<script setup lang="ts">
/**
 * Where a certificate is bound (M4 WP-4a): target, service, the version last pushed there and
 * what the device was last seen presenting, with "push now" for each (WP-4b). The impact tree
 * that sat above it (M4-Q07) became the topology page (UI v2 WP-4, W4-Q3 A): "view in
 * topology" opens it. Bindings are changed on the target's page.
 */
import { NAlert, NCard, NDataTable, NSpace, NText, useMessage } from 'naive-ui'
import { computed, h, onMounted, ref } from 'vue'
import { useI18n } from 'vue-i18n'
import { useRouter } from 'vue-router'

import type { CertVersion } from '@/api/certificates'
import { targetsApi, type Binding } from '@/api/targets'
import ActionButton from '@/components/ActionButton.vue'
import CardHeader from '@/components/CardHeader.vue'
import PushDialog from '@/components/push/PushDialog.vue'
import { useBindingCheck } from '@/components/push/useBindingCheck'
import TableColumnSettings from '@/components/table-columns/TableColumnSettings.vue'
import {
  useTableColumns,
  type TableColumnDef,
} from '@/components/table-columns/useTableColumns'
import { tableButton } from '@/components/tableButton'
import { tableLink } from '@/components/TableLink'
import { canCheck } from '@/composables/bindingCheck'
import { colonHex, shortHex } from '@/composables/certificateList'
import { useApiError } from '@/composables/useApiError'
import { useLabels } from '@/composables/useLabels'
import { usePushLabels } from '@/composables/usePushLabels'
import { useAuthStore } from '@/stores/auth'

const props = defineProps<{
  certificateId: string
  certificateName: string
  versions: readonly CertVersion[]
}>()

const { t } = useI18n()
const router = useRouter()
const auth = useAuthStore()
const message = useMessage()
const describe = useApiError()
const labels = useLabels()
const pushLabels = usePushLabels()

const bindings = ref<Binding[]>([])
const checks = useBindingCheck(bindings)
const loading = ref(false)
const error = ref<string | null>(null)
const pushing = ref<Binding | null>(null)
const showPush = ref(false)

const canPush = (row: Binding) =>
  auth.can('push.execute', { tenantId: row.tenant_id, siteId: row.site_id })
const anyPush = computed(() => bindings.value.some(canPush))

function openPush(row: Binding): void {
  pushing.value = row
  showPush.value = true
}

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
    render: (row) => pushLabels.kind(row.target_kind),
  },
  {
    key: 'service',
    title: t('bindings.service'),
    defaultVisible: true,
    defaultWidth: 120,
    ellipsis: true,
    render: (row) => pushLabels.scoped(row.service, row.scope),
  },
  {
    key: 'version',
    title: t('bindings.currentVersion'),
    defaultVisible: true,
    defaultWidth: 120,
    ellipsis: true,
    render: (row) => versionLabel(row.current_version_id),
  },
  ...checks.columns(),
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
  {
    key: 'actions',
    title: t('common.actions'),
    defaultVisible: true,
    defaultWidth: 200,
    pin: 'end',
    className: 'crx-nowrap',
    render: (row) =>
      canPush(row)
        ? h(NSpace, { size: 4, wrap: false }, () => [
            tableButton(t('push.pushNow'), () => openPush(row), {
              ariaLabel: t('push.pushNowLabel', {
                target: row.target_name,
                service: pushLabels.scoped(row.service, row.scope),
              }),
            }),
            canCheck(row)
              ? tableButton(
                  checks.running.value.has(row.id) ? t('bindings.checking') : t('bindings.checkNow'),
                  () => void checks.check(row),
                  {
                    ariaLabel: t('bindings.checkNowLabel', {
                      target: row.target_name,
                      service: pushLabels.scoped(row.service, row.scope),
                    }),
                  },
                )
              : null,
          ])
        : null,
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
  <n-card>
    <template #header>
      <card-header :title="t('bindings.title')">
        <action-button
          v-if="bindings.length > 0"
          :aria-label="t('topology.openCertificateLabel', { name: certificateName })"
          @click="router.push({ name: 'topology', query: { certificate: certificateId } })"
        >
          {{ t('topology.open') }}
        </action-button>
      </card-header>
    </template>
    <n-text
      depth="3"
      class="crx-help intro"
    >
      {{ anyPush ? t('bindings.certificateIntroPush') : t('bindings.certificateIntro') }}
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
    <push-dialog
      v-model:show="showPush"
      :binding="pushing"
    />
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
