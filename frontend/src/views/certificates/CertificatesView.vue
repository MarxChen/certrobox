<script setup lang="ts">
/**
 * Certificate list (M2 WP-7a; design v5 A3, mockup「憑證清單」). The API computes each
 * certificate's remaining days and expiry status (Q-27 E2) and filters, sorts, pages and counts
 * on the server. Bindings, push state and push actions belong to M4 and are not shown.
 */
import {
  NAlert,
  NButton,
  NCard,
  NDataTable,
  NDatePicker,
  NForm,
  NFormItem,
  NInput,
  NSelect,
  NText,
  NTooltip,
  useMessage,
  type SelectOption,
} from 'naive-ui'
import {
  AlertTriangle,
  CalendarOff,
  Certificate as CertificateIcon,
  Clock,
} from '@vicons/tabler'
import { computed, h, onMounted, ref, type Component, type VNodeChild } from 'vue'
import { useI18n } from 'vue-i18n'
import { useRouter } from 'vue-router'

import {
  EXPIRY_STATUSES,
  SELF_SIGNED,
  certificatesApi,
  type Certificate,
  type ExpiryStatus,
  type IssuerCount,
  type StatusCounts,
} from '@/api/certificates'
import { sitesApi, tenantsApi, type Site, type Tenant } from '@/api/tenants'
import ActionButton from '@/components/ActionButton.vue'
import KpiTile from '@/components/KpiTile.vue'
import PageHeader from '@/components/PageHeader.vue'
import StatusBadge from '@/components/StatusBadge.vue'
import TableColumnSettings from '@/components/table-columns/TableColumnSettings.vue'
import {
  useTableColumns,
  type TableColumnDef,
} from '@/components/table-columns/useTableColumns'
import { tableButton } from '@/components/tableButton'
import { tableLink } from '@/components/TableLink'
import {
  CERT_LIST_DEFAULTS,
  EXPIRY_BADGE,
  dateRange,
  dnAttribute,
  listSort,
  shortHex,
  toCertificateFilter,
  type CertListFilters,
} from '@/composables/certificateList'
import { CREATE_ROUTES, type CreateKind } from '@/composables/certificateCreate'
import { useApiError } from '@/composables/useApiError'
import { useLabels } from '@/composables/useLabels'
import { offeredPageSize, PAGE_SIZES, useListQuery } from '@/composables/useListQuery'
import { useAuthStore } from '@/stores/auth'

const { t } = useI18n()
const router = useRouter()
const message = useMessage()
const auth = useAuthStore()
const describe = useApiError()
const labels = useLabels()

const items = ref<Certificate[]>([])
const total = ref(0)
const counts = ref<StatusCounts | null>(null)
const issuers = ref<IssuerCount[]>([])
const tenants = ref<Tenant[]>([])
const sites = ref<Site[]>([])
const loading = ref(false)
const error = ref<string | null>(null)

const tenantName = computed(() => new Map(tenants.value.map((x) => [x.id, x.name])))
const siteName = computed(() => new Map(sites.value.map((x) => [x.id, x.name])))
const manyTenants = computed(() => auth.isPlatform('cert.read') || tenants.value.length > 1)

// --- create (WP-7b) ----------------------------------------------------------------------

const canCreate = computed(() => auth.canAny('cert.write'))
/** Import needs the private key upload switch (a new certificate always has its key). */
const keyUploadEnabled = ref(true)

function openCreate(kind: CreateKind): void {
  void router.push({ name: CREATE_ROUTES[kind] })
}

// --- filters (kept in the URL query, so going back to the list restores them) ----------

const list = useListQuery<CertListFilters>(CERT_LIST_DEFAULTS)
// A size typed into the URL that the list does not offer (or the API refuses) falls back.
list.pageSize.value = offeredPageSize(list.pageSize.value)
const filters = list.filters
const sort = computed({
  get: () => listSort(list.sort.value),
  set: (value: string) => {
    list.sort.value = value === 'name' ? 'name' : null
  },
})

const range = computed<[number, number] | null>({
  get: () => dateRange(filters.value),
  set: (value) => {
    filters.value.from = value ? String(value[0]) : null
    filters.value.to = value ? String(value[1]) : null
  },
})

const tenantOptions = computed<SelectOption[]>(() =>
  tenants.value.map((x) => ({ label: x.name, value: x.id })),
)
const siteOptions = computed<SelectOption[]>(() =>
  sites.value
    .filter((s) => !filters.value.tenant_id || s.tenant_id === filters.value.tenant_id)
    .map((s) => ({
      label: manyTenants.value ? `${tenantName.value.get(s.tenant_id) ?? ''} / ${s.name}` : s.name,
      value: s.id,
    })),
)
const issuerOptions = computed<SelectOption[]>(() =>
  issuers.value.map((row) => ({
    label: `${row.self_signed ? t('certs.selfSigned') : (row.issuer_dn ?? '')} (${row.count})`,
    value: row.self_signed ? SELF_SIGNED : (row.issuer_dn ?? ''),
  })),
)
const sortOptions = computed<SelectOption[]>(() => [
  { label: t('certs.sortDays'), value: 'days' },
  { label: t('certs.sortName'), value: 'name' },
])

async function load(): Promise<void> {
  loading.value = true
  error.value = null
  const filter = toCertificateFilter(filters.value)
  const offset = (list.page.value - 1) * list.pageSize.value
  try {
    const [page, summary, issuerRows] = await Promise.all([
      certificatesApi.list(filter, sort.value, list.pageSize.value, offset),
      certificatesApi.summary(filter),
      certificatesApi.issuers(filter),
    ])
    items.value = page.items
    total.value = page.total
    counts.value = summary
    issuers.value = issuerRows
  } catch (e) {
    error.value = describe(e)
    items.value = []
    total.value = 0
  } finally {
    loading.value = false
  }
}

function search(): void {
  list.page.value = 1
  list.commit()
  void load()
}

function clearFilters(): void {
  list.reset()
  list.commit()
  void load()
}

function setStatus(status: ExpiryStatus | null): void {
  filters.value.status = status
  search()
}

function toggleStatus(status: ExpiryStatus): void {
  setStatus(filters.value.status === status ? null : status)
}

/** The warning KPI tiles (KpiTile.md); 有效 and 待簽回 are in the status drop-down only. */
const STATUS_KPIS: readonly { status: 'soon' | 'urgent' | 'expired'; icon: Component }[] = [
  { status: 'soon', icon: Clock },
  { status: 'urgent', icon: AlertTriangle },
  { status: 'expired', icon: CalendarOff },
]

const statusOptions = computed<SelectOption[]>(() =>
  EXPIRY_STATUSES.map((status) => ({ label: t(`certs.status.${status}`), value: status })),
)

function statusCount(status: ExpiryStatus): number {
  return counts.value?.[status] ?? 0
}

const pagination = computed(() => ({
  page: list.page.value,
  pageSize: list.pageSize.value,
  itemCount: total.value,
  // Rows per page (M5 WP-2d, F-4), kept in the URL like the page.
  showSizePicker: true,
  pageSizes: [...PAGE_SIZES],
  onUpdatePage: (page: number) => {
    list.page.value = page
    list.commit()
    void load()
  },
  onUpdatePageSize: (size: number) => {
    list.pageSize.value = offeredPageSize(size)
    list.page.value = 1
    list.commit()
    void load()
  },
}))

// --- table -----------------------------------------------------------------------------

const NO_WRAP = 'crx-nowrap'

/** Monospace value, shortened by the cell; the full value is in the tooltip. */
function mono(full: string, shown: string = full): VNodeChild {
  return h(NTooltip, null, {
    trigger: () => h('span', { class: 'crx-mono' }, shown),
    default: () => full,
  })
}

function issuerText(row: Certificate): string {
  const version = row.current_version
  if (!version) return ''
  if (version.subject_dn === version.issuer_dn) return t('certs.selfSigned')
  return dnAttribute(version.issuer_dn, 'CN') ?? version.issuer_dn
}

function sitesText(row: Certificate): string {
  if (row.site_ids.length === 0) return t('certs.shared')
  return row.site_ids.map((id) => siteName.value.get(id) ?? id).join(t('common.listSeparator'))
}

function daysText(row: Certificate): string {
  return row.days_remaining === null ? '' : String(row.days_remaining)
}

// Not "statusBadge": the template's <status-badge> would resolve to a setup binding of that name.
function statusCell(row: Certificate): VNodeChild {
  return h(StatusBadge, {
    status: EXPIRY_BADGE[row.expiry_status],
    label: t(`certs.status.${row.expiry_status}`),
  })
}

const columnDefs = (): TableColumnDef<Certificate>[] => [
  {
    key: 'name',
    title: t('certs.columns.name'),
    defaultVisible: true,
    defaultWidth: 200,
    pin: 'start',
    ellipsis: true,
    render: (row) => tableLink({ name: 'certificate-detail', params: { id: row.id } }, row.name),
  },
  // Right after the name (W3-Q4), so it is in view without scrolling sideways.
  {
    key: 'status',
    title: t('certs.columns.status'),
    defaultVisible: true,
    defaultWidth: 140,
    className: NO_WRAP,
    render: statusCell,
  },
  ...(manyTenants.value
    ? [
        {
          key: 'tenant',
          title: t('certs.columns.tenant'),
          defaultVisible: true,
          defaultWidth: 140,
          ellipsis: true,
          render: (row: Certificate) => tenantName.value.get(row.tenant_id) ?? row.tenant_id,
        },
      ]
    : []),
  {
    key: 'cn',
    title: t('certs.columns.cn'),
    defaultVisible: true,
    defaultWidth: 200,
    ellipsis: true,
    render: (row) =>
      row.current_version ? (dnAttribute(row.current_version.subject_dn, 'CN') ?? '') : '',
  },
  {
    key: 'issuer',
    title: t('certs.columns.issuer'),
    defaultVisible: true,
    defaultWidth: 180,
    ellipsis: true,
    render: issuerText,
  },
  {
    key: 'not_after',
    title: t('certs.columns.notAfter'),
    defaultVisible: true,
    defaultWidth: 130,
    className: NO_WRAP,
    render: (row) => (row.current_version ? labels.date(row.current_version.not_after) : ''),
  },
  {
    key: 'days',
    title: t('certs.columns.days'),
    defaultVisible: true,
    defaultWidth: 100,
    align: 'right',
    className: `crx-num ${NO_WRAP}`,
    render: daysText,
  },
  {
    key: 'versions',
    title: t('certs.columns.versions'),
    defaultVisible: true,
    defaultWidth: 90,
    align: 'right',
    className: `crx-num ${NO_WRAP}`,
    render: (row) => String(row.version_count),
  },
  {
    key: 'sites',
    title: t('certs.columns.sites'),
    defaultVisible: true,
    defaultWidth: 160,
    ellipsis: true,
    render: sitesText,
  },
  {
    key: 'tags',
    title: t('certs.columns.tags'),
    defaultVisible: false,
    defaultWidth: 160,
    ellipsis: true,
    render: (row) => row.tags.join(t('common.listSeparator')),
  },
  {
    key: 'fingerprint',
    title: t('certs.columns.fingerprint'),
    // Hidden by default (W3-Q4); "欄位" shows it.
    defaultVisible: false,
    defaultWidth: 180,
    render: (row) =>
      row.current_version
        ? mono(
            row.current_version.fingerprint_sha256,
            shortHex(row.current_version.fingerprint_sha256),
          )
        : '',
  },
  {
    key: 'actions',
    title: t('common.actions'),
    defaultVisible: true,
    defaultWidth: 90,
    pin: 'end',
    className: NO_WRAP,
    render: (row) =>
      tableButton(
        t('certs.open'),
        () => void router.push({ name: 'certificate-detail', params: { id: row.id } }),
        { ariaLabel: t('certs.openLabel', { name: row.name }) },
      ),
  },
]

const columnsCtl = useTableColumns<Certificate>('certificates', columnDefs, (e) =>
  message.error(t('preferences.saveFailed', { error: describe(e) })),
)

onMounted(async () => {
  // Names for the tenant and Site columns; a caller without tenant.read / site.read still
  // gets the list (ids are shown instead).
  const [tenantRows, siteRows, options] = await Promise.allSettled([
    tenantsApi.list(),
    sitesApi.list(),
    canCreate.value ? certificatesApi.importOptions() : Promise.resolve(null),
  ])
  if (tenantRows.status === 'fulfilled') tenants.value = tenantRows.value
  if (siteRows.status === 'fulfilled') sites.value = siteRows.value
  if (options.status === 'fulfilled' && options.value) {
    keyUploadEnabled.value = options.value.private_key_upload_enabled
  }
  await load()
})
</script>

<template>
  <page-header :title="t('certs.title')">
    <template v-if="canCreate">
      <n-tooltip
        v-if="!keyUploadEnabled"
        key="import-off"
      >
        <template #trigger>
          <!-- A disabled button gets no pointer events; the span carries the tooltip. -->
          <span>
            <n-button
              type="primary"
              disabled
            >
              {{ t('certs.create.importOff') }}
            </n-button>
          </span>
        </template>
        {{ t('certs.create.keyUploadDisabled') }}
      </n-tooltip>
      <n-button
        v-else
        key="import"
        type="primary"
        @click="openCreate('import')"
      >
        {{ t('certs.create.titles.import') }}
      </n-button>
      <action-button @click="openCreate('self_signed')">
        {{ t('certs.create.titles.self_signed') }}
      </action-button>
      <action-button @click="openCreate('csr')">
        {{ t('certs.create.titles.csr') }}
      </action-button>
    </template>
  </page-header>

  <!-- KPI tiles: the counts from /summary (tenant filtered); a tile toggles its status filter. -->
  <div
    class="crx-kpi-row"
    data-testid="cert-kpis"
  >
    <kpi-tile
      :label="t('certs.kpi.total')"
      :value="counts?.total ?? 0"
      :meta="t('certs.kpi.totalMeta')"
      :icon="CertificateIcon"
      :pressed="filters.status === null"
      :title="t('certs.kpi.totalHint')"
      data-status="all"
      @click="setStatus(null)"
    />
    <kpi-tile
      v-for="kpi in STATUS_KPIS"
      :key="kpi.status"
      :label="t(`certs.status.${kpi.status}`)"
      :value="statusCount(kpi.status)"
      :meta="t(`certs.kpi.${kpi.status}Meta`)"
      :tone="kpi.status"
      :icon="kpi.icon"
      :pressed="filters.status === kpi.status"
      :title="t('certs.kpi.filterHint')"
      :data-status="kpi.status"
      @click="toggleStatus(kpi.status)"
    />
  </div>

  <n-card>
    <n-form
      id="cert-filters"
      inline
      :show-feedback="false"
      :show-label="false"
      class="filters"
      @submit.prevent="search"
    >
      <n-form-item>
        <n-input
          v-model:value="filters.q"
          :placeholder="t('certs.searchPlaceholder')"
          clearable
          class="search"
        />
      </n-form-item>
      <n-form-item>
        <n-select
          :value="filters.status"
          :options="statusOptions"
          :placeholder="t('certs.allStatuses')"
          clearable
          class="select"
          data-testid="status-filter"
          @update:value="setStatus"
        />
      </n-form-item>
      <n-form-item v-if="manyTenants">
        <n-select
          v-model:value="filters.tenant_id"
          :options="tenantOptions"
          :placeholder="t('certs.allTenants')"
          clearable
          filterable
          class="select"
          @update:value="filters.site_id = null"
        />
      </n-form-item>
      <n-form-item>
        <n-select
          v-model:value="filters.site_id"
          :options="siteOptions"
          :placeholder="t('certs.allSites')"
          clearable
          filterable
          class="select"
        />
      </n-form-item>
      <n-form-item>
        <n-select
          v-model:value="filters.issuer"
          :options="issuerOptions"
          :placeholder="t('certs.allIssuers')"
          clearable
          filterable
          class="select wide"
        />
      </n-form-item>
      <n-form-item>
        <n-input
          v-model:value="filters.tag"
          :placeholder="t('certs.tagPlaceholder')"
          clearable
          class="select"
        />
      </n-form-item>
      <n-form-item>
        <n-date-picker
          v-model:value="range"
          type="daterange"
          clearable
          :start-placeholder="t('certs.expiresFrom')"
          :end-placeholder="t('certs.expiresTo')"
        />
      </n-form-item>
      <n-form-item>
        <n-select
          v-model:value="sort"
          :options="sortOptions"
          class="select"
          @update:value="search"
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
    <!-- Search / clear sit with 欄位 above the table (owner's request 2026-12-13); the
         search button still submits the filter form, so Enter in a field searches too. -->
    <div
      class="crx-table-tools"
      data-testid="table-tools"
    >
      <n-button
        type="primary"
        attr-type="submit"
        form="cert-filters"
      >
        {{ t('common.search') }}
      </n-button>
      <action-button @click="clearFilters">
        {{ t('common.reset') }}
      </action-button>
      <table-column-settings :controller="columnsCtl" />
      <n-text
        depth="3"
        class="count"
      >
        {{ t('certs.count', { n: total }) }}
      </n-text>
    </div>
    <n-data-table
      remote
      size="small"
      :single-line="true"
      :columns="columnsCtl.tableColumns.value"
      :data="items"
      :loading="loading"
      :row-key="(row: Certificate) => row.id"
      :pagination="pagination"
      :scroll-x="columnsCtl.scrollX.value"
      table-layout="fixed"
      :data-table-key="columnsCtl.tableKey"
    >
      <template #empty>
        {{ t('certs.empty') }}
      </template>
    </n-data-table>
  </n-card>
</template>

<style scoped>
.count {
  align-self: center;
}

/* No reserved error line under each filter: rows sit a space-3 apart. */
.filters {
  flex-wrap: wrap;
  row-gap: var(--space-3);
  margin-bottom: var(--space-4);
}

.search {
  width: min(320px, calc(100vw - 64px));
}

.select {
  width: 180px;
}

.select.wide {
  width: 240px;
}

.gap {
  margin-bottom: var(--space-3);
}
</style>
