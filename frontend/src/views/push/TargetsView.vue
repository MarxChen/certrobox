<script setup lang="ts">
/**
 * Push targets (M4 WP-4a): the devices certificates are pushed to. Everyone with `cert.read`
 * sees the targets of their scope; creating and changing them needs `target.manage` (W4-b).
 */
import {
  NAlert,
  NButton,
  NCard,
  NDataTable,
  NForm,
  NFormItem,
  NInput,
  NSelect,
  NText,
  useMessage,
} from 'naive-ui'
import { computed, h, onMounted, ref } from 'vue'
import { useI18n } from 'vue-i18n'
import { useRouter } from 'vue-router'

import { targetsApi, type DeviceKind, type Target } from '@/api/targets'
import { sitesApi, tenantsApi, type Site, type Tenant } from '@/api/tenants'
import ActionButton from '@/components/ActionButton.vue'
import PageHeader from '@/components/PageHeader.vue'
import TargetDialog from '@/components/push/TargetDialog.vue'
import StatusBadge from '@/components/StatusBadge.vue'
import TableColumnSettings from '@/components/table-columns/TableColumnSettings.vue'
import {
  useTableColumns,
  type TableColumnDef,
} from '@/components/table-columns/useTableColumns'
import { tableLink } from '@/components/TableLink'
import { targetGaps } from '@/composables/targets'
import { useApiError } from '@/composables/useApiError'
import { useLabels } from '@/composables/useLabels'
import { useListQuery } from '@/composables/useListQuery'
import { useAuthStore } from '@/stores/auth'

const { t } = useI18n()
const router = useRouter()
const auth = useAuthStore()
const message = useMessage()
const describe = useApiError()
const labels = useLabels()

const targets = ref<Target[]>([])
const kinds = ref<DeviceKind[]>([])
const tenants = ref<Tenant[]>([])
const sites = ref<Site[]>([])
const loading = ref(false)
const error = ref<string | null>(null)
const showDialog = ref(false)

const filterSite = ref<string | null>(null)
const filterKind = ref<string | null>(null)
// The search words live in the URL (?q=), so the global search's "view all" opens this list
// already filtered (UI v2 WP-5, W5-Q3 A).
const list = useListQuery<{ q: string | null }>({ q: null })
const filters = list.filters

const tenantName = computed(() => new Map(tenants.value.map((x) => [x.id, x.name])))
const siteName = computed(() => new Map(sites.value.map((x) => [x.id, x.name])))
const kindOf = computed(() => new Map(kinds.value.map((k) => [k.kind, k])))
const manyTenants = computed(() => new Set(sites.value.map((s) => s.tenant_id)).size > 1)

const manageableSites = computed(() =>
  sites.value.filter((s) => auth.can('target.manage', { tenantId: s.tenant_id, siteId: s.id })),
)
const canCreate = computed(() => manageableSites.value.length > 0 && kinds.value.length > 0)

const siteOptions = computed(() =>
  sites.value.map((s) => ({
    label: manyTenants.value ? `${tenantName.value.get(s.tenant_id) ?? ''} / ${s.name}` : s.name,
    value: s.id,
  })),
)
const kindOptions = computed(() =>
  kinds.value.map((k) => ({ label: t(`targets.kinds.${k.kind}`), value: k.kind })),
)

async function load(): Promise<void> {
  loading.value = true
  error.value = null
  try {
    targets.value = await targetsApi.list({
      site_id: filterSite.value ?? undefined,
      kind: filterKind.value ?? undefined,
      q: filters.value.q?.trim() || undefined,
    })
  } catch (e) {
    error.value = describe(e)
  } finally {
    loading.value = false
  }
}

function search(): void {
  list.commit()
  void load()
}

function clearFilters(): void {
  list.reset()
  filterSite.value = null
  filterKind.value = null
  list.commit()
  void load()
}

function siteLabel(row: Target): string {
  const site = siteName.value.get(row.site_id) ?? row.site_id
  return manyTenants.value ? `${tenantName.value.get(row.tenant_id) ?? ''} / ${site}` : site
}

function address(row: Target): string {
  const base = `${row.host}:${row.port}`
  return row.ip ? `${base} (${row.ip})` : base
}

function state(row: Target) {
  const gaps = targetGaps(row, kindOf.value.get(row.kind) ?? null)
  if (gaps.includes('locked')) {
    return h(StatusBadge, { status: 'critical', label: t('targets.state.locked') })
  }
  if (gaps.length > 0) {
    return h(StatusBadge, {
      status: 'unknown',
      label: t('targets.state.incomplete'),
      value: gaps.map((g) => t(`targets.gaps.${g}`)).join(t('common.listSeparator')),
    })
  }
  return h(StatusBadge, { status: 'valid', label: t('targets.state.ready') })
}

const columns = (): TableColumnDef<Target>[] => [
  {
    key: 'name',
    title: t('targets.name'),
    defaultVisible: true,
    defaultWidth: 200,
    pin: 'start',
    ellipsis: true,
    render: (row) => tableLink({ name: 'target-detail', params: { id: row.id } }, row.name),
  },
  {
    key: 'kind',
    title: t('targets.kind'),
    defaultVisible: true,
    defaultWidth: 130,
    ellipsis: true,
    render: (row) => t(`targets.kinds.${row.kind}`),
  },
  {
    key: 'site',
    title: t('targets.site'),
    defaultVisible: true,
    defaultWidth: 180,
    ellipsis: true,
    render: siteLabel,
  },
  {
    key: 'address',
    title: t('targets.address'),
    defaultVisible: true,
    defaultWidth: 240,
    ellipsis: true,
    render: address,
  },
  {
    key: 'state',
    title: t('targets.stateTitle'),
    defaultVisible: true,
    defaultWidth: 220,
    ellipsis: true,
    render: state,
  },
  {
    key: 'bindings',
    title: t('targets.bindingCount'),
    defaultVisible: true,
    defaultWidth: 90,
    render: (row) => String(row.binding_count),
  },
  {
    key: 'pins',
    title: t('targets.pinCount'),
    defaultVisible: false,
    defaultWidth: 90,
    render: (row) => String(row.tls_pins.length),
  },
  {
    key: 'updated',
    title: t('targets.updatedAt'),
    defaultVisible: false,
    defaultWidth: 170,
    ellipsis: true,
    render: (row) => labels.dateTime(row.updated_at),
  },
]

const columnsCtl = useTableColumns<Target>('targets', columns, (e) =>
  message.error(t('preferences.saveFailed', { error: describe(e) })),
)

async function onSaved(target: Target): Promise<void> {
  message.success(t('common.saved'))
  await router.push({ name: 'target-detail', params: { id: target.id } })
}

onMounted(async () => {
  try {
    const [kindList, tenantList, siteList] = await Promise.all([
      targetsApi.deviceKinds(),
      tenantsApi.list().catch(() => [] as Tenant[]),
      sitesApi.list(),
    ])
    kinds.value = kindList
    tenants.value = tenantList
    sites.value = siteList
  } catch (e) {
    error.value = describe(e)
  }
  await load()
})
</script>

<template>
  <page-header :title="t('targets.title')">
    <n-button
      v-if="canCreate"
      type="primary"
      @click="showDialog = true"
    >
      {{ t('targets.create') }}
    </n-button>
  </page-header>
  <n-card>
    <n-text
      depth="3"
      class="crx-help intro"
    >
      {{ t('targets.intro') }}
    </n-text>
    <n-alert
      v-if="error"
      type="error"
      :show-icon="false"
      class="gap"
    >
      {{ error }}
    </n-alert>
    <n-form
      id="target-filters"
      inline
      :show-feedback="false"
      :show-label="false"
      class="filters"
      @submit.prevent="search"
    >
      <n-form-item>
        <n-input
          v-model:value="filters.q"
          :placeholder="t('targets.searchPlaceholder')"
          :maxlength="200"
          clearable
          class="filter"
        />
      </n-form-item>
      <n-form-item>
        <n-select
          v-model:value="filterSite"
          :options="siteOptions"
          :placeholder="t('targets.filterSite')"
          clearable
          filterable
          class="filter"
          @update:value="load"
        />
      </n-form-item>
      <n-form-item>
        <n-select
          v-model:value="filterKind"
          :options="kindOptions"
          :placeholder="t('targets.filterKind')"
          clearable
          class="filter"
          @update:value="load"
        />
      </n-form-item>
    </n-form>
    <div class="crx-table-tools">
      <n-button
        type="primary"
        attr-type="submit"
        form="target-filters"
      >
        {{ t('common.search') }}
      </n-button>
      <action-button @click="clearFilters">
        {{ t('common.reset') }}
      </action-button>
      <table-column-settings :controller="columnsCtl" />
    </div>
    <n-data-table
      size="small"
      :single-line="true"
      :columns="columnsCtl.tableColumns.value"
      :data="targets"
      :loading="loading"
      :row-key="(row: Target) => row.id"
      :scroll-x="columnsCtl.scrollX.value"
      table-layout="fixed"
      :data-table-key="columnsCtl.tableKey"
    >
      <template #empty>
        {{ t('targets.empty') }}
      </template>
    </n-data-table>
    <target-dialog
      v-model:show="showDialog"
      :target="null"
      :kinds="kinds"
      :sites="manageableSites"
      :tenant-names="tenantName"
      @saved="onSaved"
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

.filter {
  width: 220px;
}

.filters {
  flex-wrap: wrap;
  row-gap: var(--space-3);
  margin-bottom: var(--space-4);
}
</style>
