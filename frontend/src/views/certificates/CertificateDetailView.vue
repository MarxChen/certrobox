<script setup lang="ts">
/**
 * Certificate details (M2 WP-7a; design v5 A3 within M2-Q14 option 1): the data M2 has, the
 * versions with their stored chain as a list (the chain graph and its checks are M3), and the
 * certificate's audit records. Bindings, push state and the impact view are M4.
 * WP-7b: new versions (import, self-signed) and CSRs (renewal, download, cancel).
 * WP-7c: downloads of a version and chain completion (in the chain dialog).
 * M3 WP-6b: inspecting a version, and the chain dialog in the shared chain graph.
 */
import {
  NAlert,
  NButton,
  NCard,
  NDataTable,
  NDescriptions,
  NDescriptionsItem,
  NForm,
  NFormItem,
  NInput,
  NInputNumber,
  NModal,
  NSelect,
  NSpace,
  NSpin,
  NText,
  NTooltip,
  useMessage,
  type SelectOption,
} from 'naive-ui'
import { computed, h, onMounted, ref, type VNodeChild } from 'vue'
import { useI18n } from 'vue-i18n'
import { useRouter } from 'vue-router'

import { auditApi, type AuditLog } from '@/api/audit'
import {
  certificatesApi,
  type Certificate,
  type CertVersion,
  type Csr,
  type DownloadOptions,
  type ImportOptions,
} from '@/api/certificates'
import { inspectionsApi } from '@/api/inspections'
import { sitesApi, tenantsApi, type Site } from '@/api/tenants'
import ActionButton from '@/components/ActionButton.vue'
import CardHeader from '@/components/CardHeader.vue'
import CertChainDialog from '@/components/certs/CertChainDialog.vue'
import CertDownloadDialog from '@/components/certs/CertDownloadDialog.vue'
import CertVersionDialog from '@/components/certs/CertVersionDialog.vue'
import CertificateBindingsCard from '@/components/push/CertificateBindingsCard.vue'
import PushJobsTable from '@/components/push/PushJobsTable.vue'
import StatusBadge from '@/components/StatusBadge.vue'
import type { StatusLevel } from '@/components/status'
import TableColumnSettings from '@/components/table-columns/TableColumnSettings.vue'
import {
  useTableColumns,
  type TableColumnDef,
} from '@/components/table-columns/useTableColumns'
import { tableButton } from '@/components/tableButton'
import { useCertError, type CreateKind } from '@/composables/certificateCreate'
import { EXPIRY_BADGE, colonHex, shortHex } from '@/composables/certificateList'
import { useConfirmDialog } from '@/composables/useConfirmDialog'
import { useLabels } from '@/composables/useLabels'
import { useAuthStore } from '@/stores/auth'
import { useBreadcrumbLabel } from '@/stores/breadcrumbs'

const props = defineProps<{ id: string }>()

const AUDIT_LIMIT = 50

const { t } = useI18n()
const confirm = useConfirmDialog()
const message = useMessage()
const auth = useAuthStore()
const router = useRouter()
const describe = useCertError()
const labels = useLabels()

const cert = ref<Certificate | null>(null)
const versions = ref<CertVersion[]>([])
const csrs = ref<Csr[]>([])
const importOptions = ref<ImportOptions | null>(null)
const downloadOptions = ref<DownloadOptions | null>(null)
const sites = ref<Site[]>([])
const siteNames = computed(() => new Map(sites.value.map((s) => [s.id, s.name])))
const tenantName = ref<string | null>(null)
const pushHistoryError = ref<string | null>(null)
const audit = ref<AuditLog[]>([])
const auditMore = ref(false)
const error = ref<string | null>(null)
const loading = ref(false)

useBreadcrumbLabel(() => cert.value?.name)

const canWrite = computed(
  () => cert.value !== null && auth.canChangeCert('cert.write', cert.value.tenant_id, cert.value.site_ids),
)
const canReadAudit = computed(() => auth.canAny('audit.read'))
// Version inspection (M3 WP-6b, M3-Q29): the API checks cert.read and inspect.run again.
const canInspect = computed(() => auth.canAny('inspect.run'))
const inspecting = ref(false)

async function inspectVersion(version: CertVersion): Promise<void> {
  if (inspecting.value) return
  inspecting.value = true
  try {
    const queued = await inspectionsApi.version(props.id, version.id)
    const first = queued.items[0]
    if (first) await router.push({ name: 'inspection-result', params: { id: first.id } })
  } catch (e) {
    message.error(describe(e))
  } finally {
    inspecting.value = false
  }
}
const siteName = computed(() => new Map(sites.value.map((s) => [s.id, s.name])))
const current = computed(() => cert.value?.current_version ?? null)

async function loadAudit(): Promise<void> {
  if (!canReadAudit.value) return
  try {
    const page = await auditApi.list(
      { object_type: 'certificate', object_id: props.id },
      null,
      AUDIT_LIMIT,
    )
    audit.value = page.items
    auditMore.value = page.next_before_id !== null
  } catch {
    // The audit card is secondary; the certificate itself is still shown.
    audit.value = []
  }
}

async function load(): Promise<void> {
  loading.value = true
  error.value = null
  try {
    const [found, list, csrRows] = await Promise.all([
      certificatesApi.get(props.id),
      certificatesApi.versions(props.id),
      certificatesApi.csrs(props.id),
    ])
    cert.value = found
    versions.value = list
    csrs.value = csrRows
    const [siteRows, tenant, options, download] = await Promise.allSettled([
      sitesApi.list(found.tenant_id),
      tenantsApi.get(found.tenant_id),
      // The upload switch and limits are for writers only (the API answers 403 otherwise).
      canWrite.value && importOptions.value === null
        ? certificatesApi.importOptions()
        : Promise.resolve(importOptions.value),
      downloadOptions.value === null
        ? certificatesApi.downloadOptions()
        : Promise.resolve(downloadOptions.value),
    ])
    sites.value = siteRows.status === 'fulfilled' ? siteRows.value : []
    tenantName.value = tenant.status === 'fulfilled' ? tenant.value.name : null
    if (options.status === 'fulfilled') importOptions.value = options.value
    if (download.status === 'fulfilled') downloadOptions.value = download.value
  } catch (e) {
    error.value = describe(e)
  } finally {
    loading.value = false
  }
  await loadAudit()
}

function sitesText(c: Certificate): string {
  if (c.site_ids.length === 0) return t('certs.shared')
  return c.site_ids.map((id) => siteName.value.get(id) ?? id).join(t('common.listSeparator'))
}

function sanText(version: CertVersion): string {
  if (version.san.length === 0) return t('common.none')
  return version.san.map((e) => e.value).join(t('common.listSeparator'))
}

function thresholdText(c: Certificate): string {
  return c.expiry_notify_days === null
    ? t('certs.thresholdInherited', { n: c.threshold_days })
    : t('certs.daysValue', { n: c.threshold_days })
}

// --- edit --------------------------------------------------------------------------------

interface EditForm {
  name: string
  tags: string[]
  site_ids: string[]
  expiry_notify_days: number | null
}

const showEdit = ref(false)
const form = ref<EditForm>({ name: '', tags: [], site_ids: [], expiry_notify_days: null })
const formError = ref<string | null>(null)
const saving = ref(false)
const siteOptions = computed<SelectOption[]>(() =>
  sites.value.map((s) => ({ label: s.name, value: s.id })),
)

function openEdit(): void {
  if (!cert.value) return
  const { name, tags, site_ids, expiry_notify_days } = cert.value
  form.value = { name, tags: [...tags], site_ids: [...site_ids], expiry_notify_days }
  formError.value = null
  showEdit.value = true
}

async function save(): Promise<void> {
  saving.value = true
  formError.value = null
  try {
    cert.value = await certificatesApi.update(props.id, {
      name: form.value.name.trim(),
      tags: form.value.tags.map((tag) => tag.trim()).filter(Boolean),
      site_ids: form.value.site_ids,
      expiry_notify_days: form.value.expiry_notify_days,
    })
    showEdit.value = false
    message.success(t('common.saved'))
    await loadAudit()
  } catch (e) {
    formError.value = describe(e)
  } finally {
    saving.value = false
  }
}

// --- versions ----------------------------------------------------------------------------

function setCurrent(version: CertVersion): void {
  confirm({
    title: t('certs.setCurrentTitle'),
    content: t('certs.setCurrentConfirm', { no: version.version_no }),
    positiveText: t('certs.setCurrent'),
    negativeText: t('common.cancel'),
    onPositiveClick: async () => {
      try {
        cert.value = await certificatesApi.setCurrentVersion(props.id, version.id)
        versions.value = await certificatesApi.versions(props.id)
        message.success(t('common.saved'))
        await loadAudit()
      } catch (e) {
        message.error(describe(e))
      }
    },
  })
}

const dialogKind = ref<CreateKind>('import')
const showDialog = ref(false)

function openDialog(kind: CreateKind): void {
  dialogKind.value = kind
  showDialog.value = true
}

// --- CSRs --------------------------------------------------------------------------------

const pendingCsr = computed(() => csrs.value.find((c) => c.status === 'pending') ?? null)

const CSR_BADGE: Record<Csr['status'], StatusLevel> = {
  pending: 'running',
  completed: 'valid',
  cancelled: 'unknown',
}

async function downloadCsr(csr: Csr): Promise<void> {
  try {
    await certificatesApi.downloadCsr(props.id, csr.id)
    await loadAudit()
  } catch (e) {
    message.error(describe(e))
  }
}

function cancelCsr(csr: Csr): void {
  confirm({
    title: t('certs.csr.cancelTitle'),
    content: t('certs.csr.cancelConfirm'),
    positiveText: t('certs.csr.cancel'),
    negativeText: t('common.close'),
    danger: true,
    onPositiveClick: async () => {
      try {
        await certificatesApi.cancelCsr(props.id, csr.id)
        message.success(t('certs.csr.cancelled'))
        await load()
      } catch (e) {
        message.error(describe(e))
      }
    },
  })
}

function versionNoOf(versionId: string | null): string {
  const found = versions.value.find((v) => v.id === versionId)
  return found ? `v${found.version_no}` : t('common.none')
}

const csrColumns = (): TableColumnDef<Csr>[] => [
  {
    key: 'created_at',
    title: t('common.createdAt'),
    defaultVisible: true,
    defaultWidth: 180,
    pin: 'start',
    className: NO_WRAP,
    render: (row) => labels.dateTime(row.created_at),
  },
  {
    key: 'status',
    title: t('certs.columns.status'),
    defaultVisible: true,
    defaultWidth: 110,
    className: NO_WRAP,
    render: (row) =>
      h(StatusBadge, { status: CSR_BADGE[row.status], label: t(`certs.csr.statuses.${row.status}`) }),
  },
  {
    key: 'subject',
    title: t('certs.subject'),
    defaultVisible: true,
    defaultWidth: 220,
    ellipsis: true,
    render: (row) => mono(row.subject_dn),
  },
  {
    key: 'san',
    title: t('certs.san'),
    defaultVisible: true,
    defaultWidth: 220,
    ellipsis: true,
    render: (row) => row.san.map((e) => e.value).join(t('common.listSeparator')),
  },
  {
    key: 'algorithm',
    title: t('certs.issue.algorithm'),
    defaultVisible: true,
    defaultWidth: 120,
    className: NO_WRAP,
    render: (row) => t(`certs.issue.algorithms.${row.algorithm}`),
  },
  {
    key: 'version',
    title: t('certs.csr.version'),
    defaultVisible: true,
    defaultWidth: 90,
    className: NO_WRAP,
    render: (row) => versionNoOf(row.version_id),
  },
  {
    key: 'closed_at',
    title: t('certs.csr.closedAt'),
    defaultVisible: false,
    defaultWidth: 180,
    className: NO_WRAP,
    render: (row) => labels.dateTime(row.closed_at),
  },
  {
    key: 'actions',
    title: t('common.actions'),
    defaultVisible: true,
    defaultWidth: 160,
    pin: 'end',
    className: NO_WRAP,
    render: (row) =>
      h(NSpace, { size: 4, wrap: false }, () => [
        tableButton(t('certs.csr.download'), () => void downloadCsr(row), {
          ariaLabel: t('certs.csr.downloadLabel', { time: labels.dateTime(row.created_at) }),
        }),
        canWrite.value && row.status === 'pending'
          ? tableButton(t('certs.csr.cancel'), () => cancelCsr(row), {
              danger: true,
              ariaLabel: t('certs.csr.cancelLabel', { time: labels.dateTime(row.created_at) }),
            })
          : null,
      ]),
  },
]

// The version a dialog is about; kept after closing so the closing animation has content.
const chainVersion = ref<CertVersion | null>(null)
const showChain = ref(false)
const downloadVersion = ref<CertVersion | null>(null)
const showDownload = ref(false)

function openChain(version: CertVersion): void {
  chainVersion.value = version
  showChain.value = true
}

function openDownload(version: CertVersion): void {
  downloadVersion.value = version
  showDownload.value = true
}

async function chainChanged(): Promise<void> {
  versions.value = await certificatesApi.versions(props.id).catch(() => versions.value)
  await loadAudit()
}

function mono(full: string, shown: string = full): VNodeChild {
  return h(NTooltip, null, {
    trigger: () => h('span', { class: 'crx-mono' }, shown),
    default: () => full,
  })
}

const NO_WRAP = 'crx-nowrap'

const versionColumns = (): TableColumnDef<CertVersion>[] => [
  {
    key: 'version_no',
    title: t('certs.versionNo'),
    defaultVisible: true,
    defaultWidth: 110,
    pin: 'start',
    className: NO_WRAP,
    render: (row) =>
      row.is_current
        ? h(NSpace, { size: 6, wrap: false, align: 'center' }, () => [
            `v${row.version_no}`,
            h(StatusBadge, { status: 'valid', label: t('certs.current') }),
          ])
        : `v${row.version_no}`,
  },
  {
    key: 'source',
    title: t('certs.source'),
    defaultVisible: true,
    defaultWidth: 100,
    className: NO_WRAP,
    render: (row) => t(`certs.sources.${row.source}`),
  },
  {
    key: 'not_before',
    title: t('certs.notBefore'),
    defaultVisible: true,
    defaultWidth: 180,
    className: NO_WRAP,
    render: (row) => labels.dateTime(row.not_before),
  },
  {
    key: 'not_after',
    title: t('certs.columns.notAfter'),
    defaultVisible: true,
    defaultWidth: 180,
    className: NO_WRAP,
    render: (row) => labels.dateTime(row.not_after),
  },
  {
    key: 'key_reused',
    title: t('certs.keyReused'),
    defaultVisible: true,
    defaultWidth: 100,
    className: NO_WRAP,
    render: (row) => (row.key_reused ? t('common.yes') : t('common.no')),
  },
  {
    key: 'chain_length',
    title: t('certs.chainLength'),
    defaultVisible: true,
    defaultWidth: 110,
    align: 'right',
    className: `crx-num ${NO_WRAP}`,
    render: (row) => String(row.chain_length),
  },
  {
    key: 'fingerprint',
    title: t('certs.columns.fingerprint'),
    defaultVisible: true,
    defaultWidth: 180,
    render: (row) => mono(row.fingerprint_sha256, shortHex(row.fingerprint_sha256)),
  },
  {
    key: 'created_at',
    title: t('common.createdAt'),
    defaultVisible: false,
    defaultWidth: 180,
    className: NO_WRAP,
    render: (row) => labels.dateTime(row.created_at),
  },
  {
    key: 'actions',
    title: t('common.actions'),
    defaultVisible: true,
    defaultWidth: 260,
    pin: 'end',
    className: NO_WRAP,
    render: (row) =>
      h(NSpace, { size: 4, wrap: false }, () => [
        tableButton(t('certs.download.button'), () => openDownload(row), {
          ariaLabel: t('certs.download.buttonLabel', { no: row.version_no }),
        }),
        tableButton(t('certs.chain'), () => openChain(row), {
          ariaLabel: t('certs.chainLabel', { no: row.version_no }),
        }),
        canInspect.value
          ? tableButton(t('certs.inspect'), () => void inspectVersion(row), {
              ariaLabel: t('certs.inspectLabel', { no: row.version_no }),
            })
          : null,
        canWrite.value && !row.is_current
          ? tableButton(t('certs.setCurrent'), () => setCurrent(row), {
              ariaLabel: t('certs.setCurrentLabel', { no: row.version_no }),
            })
          : null,
      ]),
  },
]

const versionsCtl = useTableColumns<CertVersion>('cert_versions', versionColumns, (e) =>
  message.error(t('preferences.saveFailed', { error: describe(e) })),
)

// After NO_WRAP and mono: the columns are built right away.
const csrCtl = useTableColumns<Csr>('certificate_csrs', csrColumns, (e) =>
  message.error(t('preferences.saveFailed', { error: describe(e) })),
)

// --- audit -------------------------------------------------------------------------------

const auditColumns = (): TableColumnDef<AuditLog>[] => [
  {
    key: 'ts',
    title: t('audit.time'),
    defaultVisible: true,
    defaultWidth: 180,
    pin: 'start',
    className: NO_WRAP,
    render: (row) => labels.dateTime(row.ts),
  },
  {
    key: 'action',
    title: t('audit.action'),
    defaultVisible: true,
    defaultWidth: 200,
    ellipsis: true,
    render: (row) => labels.action(row.action),
  },
  {
    key: 'actor',
    title: t('audit.actor'),
    defaultVisible: true,
    defaultWidth: 140,
    ellipsis: true,
    render: (row) => (row.actor_user_id ? row.actor_label : t('audit.system')),
  },
  {
    key: 'result',
    title: t('audit.result'),
    defaultVisible: true,
    defaultWidth: 100,
    className: NO_WRAP,
    render: (row) =>
      row.result === 'success'
        ? h(StatusBadge, { status: 'valid', label: t('audit.success') })
        : h(StatusBadge, { status: 'urgent', label: t('audit.failure') }),
  },
  {
    key: 'reason',
    title: t('audit.reason'),
    defaultVisible: true,
    defaultWidth: 180,
    ellipsis: true,
    render: (row) => row.reason ?? '',
  },
]

const auditCtl = useTableColumns<AuditLog>('certificate_audit', auditColumns, (e) =>
  message.error(t('preferences.saveFailed', { error: describe(e) })),
)

const auditLink = computed(() => ({
  name: 'audit',
  query: { object_type: 'certificate', object_id: props.id },
}))

onMounted(load)
</script>

<template>
  <div class="stack">
    <n-alert
      v-if="error"
      key="error"
      type="error"
      :show-icon="false"
    >
      {{ error }}
    </n-alert>
    <n-spin
      v-if="loading && !cert"
      key="loading"
      size="small"
    />

    <n-card
      v-if="cert"
      key="basics"
    >
      <template #header>
        <card-header :title="cert.name">
          <action-button
            v-if="canWrite"
            @click="openEdit"
          >
            {{ t('common.edit') }}
          </action-button>
        </card-header>
      </template>
      <n-descriptions
        :column="1"
        label-placement="left"
      >
        <n-descriptions-item :label="t('certs.columns.status')">
          <status-badge
            :status="EXPIRY_BADGE[cert.expiry_status]"
            :label="t(`certs.status.${cert.expiry_status}`)"
            :value="cert.days_remaining === null ? undefined : t('certs.daysValue', { n: cert.days_remaining })"
          />
          <n-text
            v-if="cert.pending_csr"
            depth="3"
            class="note"
          >
            {{ t('certs.pendingCsr') }}
          </n-text>
        </n-descriptions-item>
        <n-descriptions-item :label="t('certs.columns.tenant')">
          {{ tenantName ?? cert.tenant_id }}
        </n-descriptions-item>
        <n-descriptions-item :label="t('certs.columns.sites')">
          {{ sitesText(cert) }}
        </n-descriptions-item>
        <n-descriptions-item :label="t('certs.columns.tags')">
          {{ cert.tags.length ? cert.tags.join(t('common.listSeparator')) : t('common.none') }}
        </n-descriptions-item>
        <n-descriptions-item :label="t('certs.threshold')">
          {{ thresholdText(cert) }}
        </n-descriptions-item>
        <n-descriptions-item :label="t('tenants.urgentDays')">
          {{ t('certs.daysValue', { n: cert.urgent_days }) }}
        </n-descriptions-item>
        <template v-if="current">
          <n-descriptions-item :label="t('certs.subject')">
            <span class="crx-mono wrap">{{ current.subject_dn }}</span>
          </n-descriptions-item>
          <n-descriptions-item :label="t('certs.san')">
            <span class="crx-mono wrap">{{ sanText(current) }}</span>
          </n-descriptions-item>
          <n-descriptions-item :label="t('certs.columns.issuer')">
            <span class="crx-mono wrap">{{ current.issuer_dn }}</span>
          </n-descriptions-item>
          <n-descriptions-item :label="t('certs.validity')">
            {{ labels.dateTime(current.not_before) }} – {{ labels.dateTime(current.not_after) }}
          </n-descriptions-item>
          <n-descriptions-item :label="t('certs.serial')">
            <span class="crx-mono wrap">{{ colonHex(current.serial_number) }}</span>
          </n-descriptions-item>
          <n-descriptions-item :label="t('certs.columns.fingerprint')">
            <span class="crx-mono wrap">{{ colonHex(current.fingerprint_sha256) }}</span>
          </n-descriptions-item>
        </template>
        <n-descriptions-item
          v-else
          :label="t('certs.currentVersion')"
        >
          {{ t('certs.noVersion') }}
        </n-descriptions-item>
        <n-descriptions-item :label="t('common.createdAt')">
          {{ labels.dateTime(cert.created_at) }}
        </n-descriptions-item>
      </n-descriptions>
    </n-card>

    <n-card
      v-if="cert"
      key="versions"
    >
      <template #header>
        <card-header :title="t('certs.versions')">
          <template v-if="canWrite">
            <action-button @click="openDialog('import')">
              {{ t('certs.version.titlesShort.import') }}
            </action-button>
            <action-button @click="openDialog('self_signed')">
              {{ t('certs.version.titlesShort.self_signed') }}
            </action-button>
          </template>
        </card-header>
      </template>
      <div class="crx-table-tools">
        <table-column-settings :controller="versionsCtl" />
      </div>
      <n-data-table
        size="small"
        :single-line="true"
        :columns="versionsCtl.tableColumns.value"
        :data="versions"
        :row-key="(row: CertVersion) => row.id"
        :scroll-x="versionsCtl.scrollX.value"
        table-layout="fixed"
        :data-table-key="versionsCtl.tableKey"
      >
        <template #empty>
          {{ t('certs.noVersions') }}
        </template>
      </n-data-table>
    </n-card>

    <certificate-bindings-card
      v-if="cert"
      key="bindings"
      :certificate-id="cert.id"
      :certificate-name="cert.name"
      :current-version-id="cert.current_version?.id ?? null"
      :versions="versions"
      :tenant-name="tenantName"
      :site-names="siteNames"
    />

    <n-card
      v-if="cert"
      key="push-history"
      :title="t('push.history')"
    >
      <n-alert
        v-if="pushHistoryError"
        type="error"
        :show-icon="false"
      >
        {{ pushHistoryError }}
      </n-alert>
      <push-jobs-table
        :filter="{ certificate_id: cert.id }"
        :page-size="10"
        @error="(e) => (pushHistoryError = e)"
      />
    </n-card>

    <n-card
      v-if="cert"
      key="csrs"
    >
      <template #header>
        <card-header :title="t('certs.csr.title')">
          <action-button
            v-if="canWrite && !pendingCsr"
            @click="openDialog('csr')"
          >
            {{ t('certs.version.titlesShort.csr') }}
          </action-button>
        </card-header>
      </template>
      <n-alert
        v-if="pendingCsr"
        type="info"
        :show-icon="false"
        class="gap"
      >
        {{ t('certs.csr.pendingHint') }}
      </n-alert>
      <div class="crx-table-tools">
        <table-column-settings :controller="csrCtl" />
      </div>
      <n-data-table
        size="small"
        :single-line="true"
        :columns="csrCtl.tableColumns.value"
        :data="csrs"
        :row-key="(row: Csr) => row.id"
        :scroll-x="csrCtl.scrollX.value"
        table-layout="fixed"
        :data-table-key="csrCtl.tableKey"
      >
        <template #empty>
          {{ t('certs.csr.empty') }}
        </template>
      </n-data-table>
    </n-card>

    <n-card
      v-if="cert && canReadAudit"
      key="audit"
      :title="t('certs.audit')"
    >
      <div class="crx-table-tools">
        <table-column-settings :controller="auditCtl" />
        <router-link
          :to="auditLink"
          class="crx-link tools-link"
        >
          {{ t('certs.auditAll') }}
        </router-link>
      </div>
      <n-data-table
        size="small"
        :single-line="true"
        :columns="auditCtl.tableColumns.value"
        :data="audit"
        :row-key="(row: AuditLog) => row.id"
        :scroll-x="auditCtl.scrollX.value"
        table-layout="fixed"
        :data-table-key="auditCtl.tableKey"
      >
        <template #empty>
          {{ t('certs.auditEmpty') }}
        </template>
      </n-data-table>
      <n-text
        v-if="auditMore"
        depth="3"
        class="crx-help more"
      >
        {{ t('certs.auditLatest', { n: AUDIT_LIMIT }) }}
      </n-text>
    </n-card>
  </div>

  <n-modal
    v-model:show="showEdit"
    preset="card"
    :title="t('certs.editTitle')"
    class="form-modal"
  >
    <n-form @submit.prevent="save">
      <n-alert
        v-if="formError"
        type="error"
        :show-icon="false"
        class="gap"
      >
        {{ formError }}
      </n-alert>
      <n-form-item :label="t('certs.columns.name')">
        <n-input
          v-model:value="form.name"
          :maxlength="200"
        />
      </n-form-item>
      <n-form-item :label="t('certs.columns.tags')">
        <n-select
          v-model:value="form.tags"
          multiple
          filterable
          tag
          :options="[]"
          :show-arrow="false"
          :placeholder="t('certs.tagsHint')"
        />
      </n-form-item>
      <n-form-item
        :label="t('certs.columns.sites')"
        :feedback="t('certs.sitesHint')"
      >
        <n-select
          v-model:value="form.site_ids"
          multiple
          filterable
          :options="siteOptions"
          :placeholder="t('certs.shared')"
        />
      </n-form-item>
      <n-form-item
        :label="t('certs.notifyDays')"
        :feedback="t('certs.notifyDaysHint')"
      >
        <n-input-number
          v-model:value="form.expiry_notify_days"
          :min="1"
          :max="3650"
          clearable
        />
      </n-form-item>
      <n-space justify="end">
        <action-button @click="showEdit = false">
          {{ t('common.cancel') }}
        </action-button>
        <n-button
          type="primary"
          attr-type="submit"
          :loading="saving"
          :disabled="!form.name.trim()"
        >
          {{ t('common.save') }}
        </n-button>
      </n-space>
    </n-form>
  </n-modal>

  <cert-version-dialog
    v-if="cert"
    v-model:show="showDialog"
    :kind="dialogKind"
    :certificate="cert"
    :options="importOptions"
    @changed="load"
  />

  <cert-chain-dialog
    v-if="chainVersion"
    v-model:show="showChain"
    :certificate-id="id"
    :version="chainVersion"
    :can-complete="canWrite"
    @changed="chainChanged"
  />

  <cert-download-dialog
    v-if="cert && downloadVersion"
    v-model:show="showDownload"
    :certificate="cert"
    :version="downloadVersion"
    :options="downloadOptions"
    @downloaded="loadAudit"
  />
</template>

<style scoped>
.stack {
  display: flex;
  flex-direction: column;
  gap: var(--space-4);
}

.note {
  margin-left: var(--space-2);
}

.wrap {
  word-break: break-all;
}

.gap {
  margin-bottom: var(--space-3);
}

.more {
  display: block;
  margin-top: var(--space-2);
}

.tools-link {
  align-self: center;
}
</style>
