<script setup lang="ts">
/**
 * One platform's trust store (M3 WP-1): where it comes from, the latest update, every stored
 * version and the root certificates of the version being viewed. System administrators may
 * update now, upload a list (appliances without internet) and switch the version in use.
 */
import {
  NAlert,
  NButton,
  NCard,
  NDataTable,
  NDescriptions,
  NDescriptionsItem,
  NSpace,
  NText,
  useMessage,
} from 'naive-ui'
import { computed, h, onBeforeUnmount, onMounted, ref, watch } from 'vue'
import { useI18n } from 'vue-i18n'

import {
  isTrustPlatform,
  trustStoresApi,
  type TrustRoot,
  type TrustStorePlatform,
  type TrustStores,
  type TrustStoreVersion,
} from '@/api/trustStores'
import ActionButton from '@/components/ActionButton.vue'
import CardHeader from '@/components/CardHeader.vue'
import StatusBadge from '@/components/StatusBadge.vue'
import TableColumnSettings from '@/components/table-columns/TableColumnSettings.vue'
import {
  useTableColumns,
  type TableColumnDef,
} from '@/components/table-columns/useTableColumns'
import { tableButton } from '@/components/tableButton'
import { fileToBase64 } from '@/composables/certificateCreate'
import { useApiError } from '@/composables/useApiError'
import { useConfirmDialog } from '@/composables/useConfirmDialog'
import { useLabels } from '@/composables/useLabels'
import { constraintSummary, mebibytes, updateState } from '@/composables/trustStores'
import { useBreadcrumbLabel } from '@/stores/breadcrumbs'

const props = defineProps<{ platform: string }>()

const POLL_MS = 3000

const i18n = useI18n()
const { t } = i18n
const message = useMessage()
const describe = useApiError()
const labels = useLabels()
const confirm = useConfirmDialog()

const valid = computed(() => isTrustPlatform(props.platform))
const platformName = computed(() =>
  valid.value ? t(`trustStores.platforms.${props.platform}`) : props.platform,
)
useBreadcrumbLabel(() => platformName.value)

const stores = ref<TrustStores | null>(null)
const versions = ref<TrustStoreVersion[]>([])
const roots = ref<TrustRoot[]>([])
const viewing = ref<string | null>(null)
const error = ref<string | null>(null)
const loading = ref(false)
const rootsLoading = ref(false)
const refreshing = ref(false)
const uploading = ref(false)
const file = ref<File | null>(null)
let timer: ReturnType<typeof setTimeout> | null = null

const info = computed<TrustStorePlatform | null>(
  () => stores.value?.platforms.find((p) => p.platform === props.platform) ?? null,
)
const canManage = computed(() => stores.value?.can_manage ?? false)
const state = computed(() => (info.value ? updateState(info.value) : null))
const viewingVersion = computed(() => versions.value.find((v) => v.id === viewing.value) ?? null)

/** `polling`: the page refreshing itself, which is not user activity (idle logout). */
async function load(polling = false): Promise<void> {
  if (!isTrustPlatform(props.platform)) return
  loading.value = stores.value === null
  try {
    const [all, list] = await Promise.all([
      trustStoresApi.list(polling),
      trustStoresApi.versions(props.platform, polling),
    ])
    stores.value = all
    versions.value = list
    error.value = null
    if (viewing.value === null || !list.some((v) => v.id === viewing.value)) {
      viewing.value = list.find((v) => v.is_active)?.id ?? list[0]?.id ?? null
    }
  } catch (e) {
    error.value = describe(e)
  } finally {
    loading.value = false
  }
  if (timer !== null) clearTimeout(timer)
  timer = info.value?.refresh_pending ? setTimeout(() => void load(true), POLL_MS) : null
}

async function loadRoots(): Promise<void> {
  if (!isTrustPlatform(props.platform) || viewing.value === null) {
    roots.value = []
    return
  }
  rootsLoading.value = true
  try {
    roots.value = await trustStoresApi.roots(props.platform, viewing.value)
  } catch (e) {
    message.error(describe(e))
  } finally {
    rootsLoading.value = false
  }
}

watch(viewing, loadRoots)

async function refresh(): Promise<void> {
  if (!isTrustPlatform(props.platform)) return
  refreshing.value = true
  try {
    await trustStoresApi.refresh(props.platform)
    message.success(t('trustStores.refreshQueued', { name: platformName.value }))
  } catch (e) {
    message.error(describe(e))
  } finally {
    refreshing.value = false
  }
  await load()
}

function pickFile(event: Event): void {
  file.value = (event.target as HTMLInputElement).files?.[0] ?? null
}

async function upload(): Promise<void> {
  if (!isTrustPlatform(props.platform) || file.value === null || !stores.value) return
  if (file.value.size > stores.value.upload_max_bytes) {
    message.error(t('trustStores.uploadTooLarge', { mb: mebibytes(stores.value.upload_max_bytes) }))
    return
  }
  uploading.value = true
  try {
    const result = await trustStoresApi.upload(props.platform, await fileToBase64(file.value))
    message.success(
      result.result === 'created'
        ? t('trustStores.uploadCreated', { count: result.root_count })
        : t('trustStores.uploadUnchanged'),
    )
    viewing.value = null
    await load()
  } catch (e) {
    message.error(describe(e))
  } finally {
    uploading.value = false
  }
}

function activate(row: TrustStoreVersion): void {
  if (!isTrustPlatform(props.platform)) return
  const platform = props.platform
  confirm({
    title: t('trustStores.activate'),
    content: t('trustStores.activateConfirm', { time: labels.dateTime(row.created_at) }),
    positiveText: t('trustStores.activate'),
    negativeText: t('common.cancel'),
    onPositiveClick: async () => {
      try {
        await trustStoresApi.activate(platform, row.id)
        message.success(t('trustStores.activated'))
        viewing.value = row.id
        await load()
      } catch (e) {
        message.error(describe(e))
      }
    },
  })
}

const NO_WRAP = 'crx-nowrap'

function none() {
  return h('span', { class: 'crx-muted' }, t('common.none'))
}

function describeCode(code: string): string {
  const key = `errors.${code}`
  return i18n.te(key) ? t(key) : code
}

const versionDefs = (): TableColumnDef<TrustStoreVersion>[] => [
  {
    key: 'created_at',
    title: t('trustStores.versionTime'),
    defaultVisible: true,
    defaultWidth: 170,
    pin: 'start',
    ellipsis: true,
    render: (row) => labels.dateTime(row.created_at),
  },
  {
    key: 'status',
    title: t('trustStores.inUse'),
    defaultVisible: true,
    defaultWidth: 110,
    className: NO_WRAP,
    render: (row) =>
      row.is_active ? h(StatusBadge, { status: 'valid', label: t('trustStores.active') }) : none(),
  },
  {
    key: 'root_count',
    title: t('trustStores.rootCount'),
    defaultVisible: true,
    defaultWidth: 100,
    className: NO_WRAP,
    render: (row) => String(row.root_count),
  },
  {
    key: 'source',
    title: t('trustStores.source'),
    defaultVisible: true,
    defaultWidth: 100,
    className: NO_WRAP,
    render: (row) => t(`trustStores.sources.${row.source}`),
  },
  {
    key: 'created_by',
    title: t('trustStores.createdBy'),
    defaultVisible: true,
    defaultWidth: 130,
    ellipsis: true,
    render: (row) => row.created_by ?? t('trustStores.system'),
  },
  {
    key: 'skipped_count',
    title: t('trustStores.skipped'),
    defaultVisible: false,
    defaultWidth: 110,
    className: NO_WRAP,
    render: (row) => String(row.skipped_count),
  },
  {
    key: 'invalid_count',
    title: t('trustStores.invalid'),
    defaultVisible: false,
    defaultWidth: 110,
    className: NO_WRAP,
    render: (row) => String(row.invalid_count),
  },
  {
    key: 'actions',
    title: t('common.actions'),
    defaultVisible: true,
    defaultWidth: 180,
    pin: 'end',
    className: NO_WRAP,
    render: (row) =>
      h(NSpace, { size: 4, wrap: false }, () => [
        row.id === viewing.value
          ? null
          : tableButton(t('trustStores.viewRoots'), () => {
              viewing.value = row.id
            }),
        canManage.value && !row.is_active
          ? tableButton(t('trustStores.activate'), () => activate(row))
          : null,
      ]),
  },
]

const rootDefs = (): TableColumnDef<TrustRoot>[] => [
  {
    key: 'subject',
    title: t('trustStores.subject'),
    defaultVisible: true,
    defaultWidth: 320,
    pin: 'start',
    ellipsis: true,
    render: (row) => row.subject,
  },
  {
    key: 'not_after',
    title: t('trustStores.notAfter'),
    defaultVisible: true,
    defaultWidth: 170,
    ellipsis: true,
    render: (row) => labels.dateTime(row.not_after),
  },
  {
    key: 'constraints',
    title: t('trustStores.constraints'),
    defaultVisible: true,
    defaultWidth: 260,
    ellipsis: true,
    render: (row) => {
      const items = constraintSummary(row)
      return items.length ? items.join(t('common.listSeparator')) : none()
    },
  },
  {
    key: 'sha256',
    title: t('trustStores.fingerprint'),
    defaultVisible: false,
    defaultWidth: 300,
    ellipsis: true,
    render: (row) => h('span', { class: 'crx-mono' }, row.sha256),
  },
  {
    key: 'not_before',
    title: t('trustStores.notBefore'),
    defaultVisible: false,
    defaultWidth: 170,
    ellipsis: true,
    render: (row) => labels.dateTime(row.not_before),
  },
]

const onPrefError = (e: unknown) =>
  message.error(t('preferences.saveFailed', { error: describe(e) }))
const versionsCtl = useTableColumns<TrustStoreVersion>(
  'trust_store_versions',
  versionDefs,
  onPrefError,
)
const rootsCtl = useTableColumns<TrustRoot>('trust_roots', rootDefs, onPrefError)

onMounted(async () => {
  await load()
  await loadRoots()
})
onBeforeUnmount(() => {
  if (timer !== null) clearTimeout(timer)
})
</script>

<template>
  <n-card>
    <template #header>
      <card-header :title="platformName">
        <n-button
          v-if="valid && canManage"
          type="primary"
          :loading="refreshing"
          :disabled="info?.refresh_pending"
          @click="refresh"
        >
          {{ t('trustStores.refresh') }}
        </n-button>
      </card-header>
    </template>
    <n-alert
      v-if="!valid"
      type="error"
      :show-icon="false"
    >
      {{ t('errors.not_found') }}
    </n-alert>
    <template v-else>
      <n-alert
        v-if="error"
        type="error"
        :show-icon="false"
        class="gap"
      >
        {{ error }}
      </n-alert>
      <n-descriptions
        v-if="info"
        :column="1"
        label-placement="left"
        size="small"
        class="gap"
      >
        <n-descriptions-item :label="t('trustStores.sourceUrl')">
          <code class="crx-mono">{{ info.source_url }}</code>
        </n-descriptions-item>
        <n-descriptions-item :label="t('trustStores.lastUpdate')">
          <span class="state">
            <status-badge
              v-if="state"
              :status="state.level"
              :label="t(`trustStores.state.${state.key}`)"
            />
            <span v-if="info.last_checked_at">{{ labels.dateTime(info.last_checked_at) }}</span>
            <span
              v-if="state?.key === 'failed' && info.last_error_code"
              class="crx-muted"
            >{{ describeCode(info.last_error_code) }}</span>
          </span>
        </n-descriptions-item>
        <n-descriptions-item :label="t('trustStores.autoUpdate')">
          {{
            stores?.auto_update
              ? t('trustStores.autoUpdateEnabled')
              : t('trustStores.autoUpdateDisabled')
          }}
        </n-descriptions-item>
      </n-descriptions>

      <div
        v-if="canManage && stores"
        class="upload gap"
      >
        <input
          type="file"
          accept=".csv,.gz,.tgz,.pem,.crt,text/csv,application/gzip"
          :aria-label="t('trustStores.uploadFile')"
          @change="pickFile"
        >
        <action-button
          :loading="uploading"
          :disabled="file === null"
          @click="upload"
        >
          {{ t('trustStores.upload') }}
        </action-button>
        <n-text
          depth="3"
          class="crx-help"
        >
          {{ t(`trustStores.uploadHint.${platform}`, { mb: mebibytes(stores.upload_max_bytes) }) }}
        </n-text>
      </div>

      <h3 class="section">
        {{ t('trustStores.versions') }}
      </h3>
      <div class="crx-table-tools">
        <table-column-settings :controller="versionsCtl" />
      </div>
      <n-data-table
        size="small"
        :single-line="true"
        :columns="versionsCtl.tableColumns.value"
        :data="versions"
        :loading="loading"
        :row-key="(row: TrustStoreVersion) => row.id"
        :scroll-x="versionsCtl.scrollX.value"
        table-layout="fixed"
        :data-table-key="versionsCtl.tableKey"
      />

      <h3 class="section">
        {{
          viewingVersion
            ? t('trustStores.rootsOf', { time: labels.dateTime(viewingVersion.created_at) })
            : t('trustStores.roots')
        }}
      </h3>
      <div class="crx-table-tools">
        <table-column-settings :controller="rootsCtl" />
      </div>
      <n-data-table
        size="small"
        :single-line="true"
        :columns="rootsCtl.tableColumns.value"
        :data="roots"
        :loading="rootsLoading"
        :row-key="(row: TrustRoot) => row.sha256"
        :pagination="{ pageSize: 20 }"
        :scroll-x="rootsCtl.scrollX.value"
        table-layout="fixed"
        :data-table-key="rootsCtl.tableKey"
      />
    </template>
  </n-card>
</template>

<style scoped>
.gap {
  margin-bottom: var(--space-3);
}

.state {
  display: inline-flex;
  align-items: center;
  gap: var(--space-2);
  flex-wrap: wrap;
}

.upload {
  display: flex;
  align-items: center;
  flex-wrap: wrap;
  gap: var(--space-2);
}

.section {
  margin: var(--space-4) 0 var(--space-1);
  font-size: 14px;
  font-weight: 600;
}
</style>
