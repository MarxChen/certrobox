<script setup lang="ts">
import {
  NAlert,
  NButton,
  NCard,
  NDataTable,
  NDatePicker,
  NDescriptions,
  NDescriptionsItem,
  NDrawer,
  NDrawerContent,
  NForm,
  NFormItem,
  NInput,
  NSelect,
  NSpace,
  NSwitch,
  NTag,
  NText,
  NTooltip,
  useMessage,
  type SelectOption,
} from 'naive-ui'
import { computed, h, onMounted, ref, type VNodeChild } from 'vue'
import { useI18n } from 'vue-i18n'
import { useRoute } from 'vue-router'

import {
  ACTION_CATEGORIES,
  auditApi,
  type AuditFilter,
  type AuditLog,
  type AuditResult,
  type AuditScopes,
} from '@/api/audit'
import ActionButton from '@/components/ActionButton.vue'
import PageHeader from '@/components/PageHeader.vue'
import StatusBadge from '@/components/StatusBadge.vue'
import TableColumnSettings from '@/components/table-columns/TableColumnSettings.vue'
import {
  useTableColumns,
  type TableColumnDef,
} from '@/components/table-columns/useTableColumns'
import { useApiError } from '@/composables/useApiError'
import { useLabels } from '@/composables/useLabels'

const { t } = useI18n()
const route = useRoute()
const message = useMessage()
const describe = useApiError()
const labels = useLabels()

function queryText(key: string): string | null {
  const value = route.query[key]
  return typeof value === 'string' && value ? value : null
}

// --- filters ---------------------------------------------------------------------------

interface FilterForm {
  range: [number, number] | null
  tenant_id: string | null
  site_id: string | null
  actor: string
  actor_user_id: string | null
  action_prefix: string | null
  action: string
  result: AuditResult | null
  trace_id: string
  object_type: string | null
  object_id: string | null
  include_access_logs: boolean
}

function emptyForm(): FilterForm {
  return {
    range: null,
    tenant_id: null,
    site_id: null,
    actor: '',
    actor_user_id: null,
    action_prefix: null,
    action: '',
    result: null,
    trace_id: '',
    object_type: null,
    object_id: null,
    include_access_logs: false,
  }
}

const form = ref<FilterForm>({
  ...emptyForm(),
  actor_user_id: queryText('actor_user_id'),
  object_type: queryText('object_type'),
  object_id: queryText('object_id'),
  trace_id: queryText('trace_id') ?? '',
})

/** The filters of the rows on screen; export uses exactly these. */
const applied = ref<AuditFilter>({})

function toFilter(f: FilterForm): AuditFilter {
  return {
    since: f.range ? new Date(f.range[0]).toISOString() : null,
    until: f.range ? new Date(f.range[1]).toISOString() : null,
    tenant_id: f.tenant_id,
    site_id: f.site_id,
    actor: f.actor.trim() || null,
    actor_user_id: f.actor_user_id,
    action_prefix: f.action_prefix,
    action: f.action.trim() || null,
    result: f.result,
    trace_id: f.trace_id.trim() || null,
    object_type: f.object_type,
    object_id: f.object_id,
    include_access_logs: f.include_access_logs,
  }
}

const scopes = ref<AuditScopes | null>(null)
const tenantOptions = computed<SelectOption[]>(() =>
  (scopes.value?.tenants ?? []).map((x) => ({ label: x.name, value: x.id })),
)
const siteOptions = computed<SelectOption[]>(() =>
  (scopes.value?.sites ?? [])
    .filter((s) => !form.value.tenant_id || s.tenant_id === form.value.tenant_id)
    .map((s) => ({ label: s.name, value: s.id })),
)
const showTenantFilter = computed(
  () => (scopes.value?.platform ?? false) || tenantOptions.value.length > 1,
)
const categoryOptions = computed<SelectOption[]>(() =>
  ACTION_CATEGORIES.map((c) => ({ label: labels.category(c), value: c })),
)
const resultOptions = computed<SelectOption[]>(() => [
  { label: t('audit.success'), value: 'success' },
  { label: t('audit.failure'), value: 'failure' },
])

// --- results ---------------------------------------------------------------------------

const items = ref<AuditLog[]>([])
const nextBeforeId = ref<number | null>(null)
const loading = ref(false)
const exporting = ref(false)
const error = ref<string | null>(null)

async function search(): Promise<void> {
  applied.value = toFilter(form.value)
  loading.value = true
  error.value = null
  try {
    const page = await auditApi.list(applied.value)
    items.value = page.items
    nextBeforeId.value = page.next_before_id
  } catch (e) {
    error.value = describe(e)
    items.value = []
    nextBeforeId.value = null
  } finally {
    loading.value = false
  }
}

async function loadMore(): Promise<void> {
  if (nextBeforeId.value === null) return
  loading.value = true
  try {
    const page = await auditApi.list(applied.value, nextBeforeId.value)
    items.value = [...items.value, ...page.items]
    nextBeforeId.value = page.next_before_id
  } catch (e) {
    error.value = describe(e)
  } finally {
    loading.value = false
  }
}

function clearFilters(): void {
  form.value = emptyForm()
  void search()
}

function onlyActor(row: AuditLog): void {
  if (!row.actor_user_id) return
  form.value = { ...form.value, actor_user_id: row.actor_user_id, actor: '' }
  selected.value = null
  void search()
}

async function exportCsv(): Promise<void> {
  exporting.value = true
  try {
    const name = await auditApi.exportCsv(applied.value, columnsCtl.exportKeys.value)
    message.success(t('audit.exportDone', { name }))
  } catch (e) {
    message.error(describe(e), { duration: 6000 })
  } finally {
    exporting.value = false
  }
}

function objectText(row: AuditLog): string {
  if (!row.object_type && !row.object_id) return t('common.none')
  return [row.object_type, row.object_id].filter(Boolean).join(' · ')
}

function scopeText(row: AuditLog): string {
  if (row.tenant_id === null) return t('audit.platformRecord')
  const tenant = row.tenant_name ?? row.tenant_id
  return row.site_id ? `${tenant} / ${row.site_name ?? row.site_id}` : tenant
}

// --- columns (shared order; table and CSV visibility chosen separately) ----------------

/** Monospace value, truncated by the cell; the full value is in the tooltip. */
function mono(value: string | number | null): VNodeChild {
  if (value === null || value === '') return null
  return h(NTooltip, null, {
    trigger: () => h('span', { class: 'crx-mono' }, String(value)),
    default: () => String(value),
  })
}

function plain(value: string | null): string {
  return value ?? ''
}

/** Same columns, in the same default order, as the CSV export (app/audit/access.py). */
const columnDefs = (): TableColumnDef<AuditLog>[] => [
  col('id', t('audit.columns.id'), false, 80, (r) => mono(r.id)),
  col('ts', t('audit.time'), true, 180, (r) => labels.dateTime(r.ts)),
  col('tenant_id', t('audit.columns.tenantId'), false, 200, (r) => mono(r.tenant_id)),
  col('tenant_name', t('audit.tenant'), true, 150, (r) =>
    r.tenant_id === null ? t('audit.platformRecord') : (r.tenant_name ?? r.tenant_id),
  ),
  col('site_id', t('audit.columns.siteId'), false, 200, (r) => mono(r.site_id)),
  col('site_name', t('audit.site'), true, 130, (r) =>
    r.site_id === null ? '' : (r.site_name ?? r.site_id),
  ),
  col('actor_user_id', t('audit.columns.actorUserId'), false, 200, (r) => mono(r.actor_user_id)),
  col('actor_label', t('audit.actor'), true, 140, (r) =>
    r.actor_user_id ? r.actor_label : t('audit.system'),
  ),
  col('source_ip', t('audit.sourceIp'), true, 140, (r) => mono(r.source_ip)),
  col('action', t('audit.action'), true, 200, (r) =>
    h(NTooltip, null, { trigger: () => labels.action(r.action), default: () => r.action }),
  ),
  col('target_name', t('audit.columns.targetName'), true, 140, (r) => plain(r.target_name), true),
  col(
    'certificate_name',
    t('audit.columns.certificateName'),
    true,
    180,
    (r) => plain(r.certificate_name),
    true,
  ),
  col('object_type', t('audit.columns.objectType'), true, 110, (r) => plain(r.object_type)),
  col('object_id', t('audit.columns.objectId'), true, 180, (r) => mono(r.object_id)),
  col('result', t('audit.result'), true, 100, (r) =>
    r.result === 'success'
      ? h(StatusBadge, { status: 'valid', label: t('audit.success') })
      : h(StatusBadge, { status: 'urgent', label: t('audit.failure') }),
  ),
  col('reason', t('audit.reason'), true, 180, (r) => plain(r.reason), true),
  col('trace_id', t('audit.traceId'), false, 220, (r) => mono(r.trace_id)),
  col('details', t('audit.details'), false, 260, (r) => JSON.stringify(r.details), true),
  col('prev_hash', t('audit.columns.prevHash'), false, 180, (r) => mono(r.prev_hash)),
  col('hash', t('audit.columns.hash'), false, 180, (r) => mono(r.hash)),
]

function col(
  key: string,
  title: string,
  visible: boolean,
  width: number,
  render: (row: AuditLog) => VNodeChild,
  ellipsis = false,
): TableColumnDef<AuditLog> {
  // Every column is in the CSV export by default (hash columns included, for archiving).
  return {
    key,
    title,
    defaultVisible: visible,
    defaultExport: true,
    defaultWidth: width,
    render,
    ellipsis,
  }
}

const columnsCtl = useTableColumns<AuditLog>('audit_log', columnDefs, (e) =>
  message.error(t('preferences.saveFailed', { error: describe(e) })),
)

/** Columns a CSV needs so its hash chain can be verified offline. */
const VERIFY_COLUMNS = [
  'ts',
  'tenant_id',
  'site_id',
  'actor_user_id',
  'actor_label',
  'source_ip',
  'action',
  'object_type',
  'object_id',
  'result',
  'reason',
  'trace_id',
  'details',
  'prev_hash',
  'hash',
]

const exportWarnings = computed(() => {
  const exported = new Set(columnsCtl.exportKeys.value)
  return VERIFY_COLUMNS.every((k) => exported.has(k)) ? [] : [t('audit.exportNotVerifiable')]
})

// --- details drawer --------------------------------------------------------------------

const selected = ref<AuditLog | null>(null)
const showDetail = computed({
  get: () => selected.value !== null,
  set: (open: boolean) => {
    if (!open) selected.value = null
  },
})

function rowProps(row: AuditLog) {
  return { style: 'cursor: pointer', onClick: () => (selected.value = row) }
}

onMounted(async () => {
  try {
    scopes.value = await auditApi.scopes()
  } catch (e) {
    error.value = describe(e)
  }
  await search()
})
</script>

<template>
  <page-header :title="t('audit.title')">
    <action-button
      :loading="exporting"
      @click="exportCsv"
    >
      {{ t('audit.export') }}
    </action-button>
  </page-header>
  <n-card>
    <n-form
      label-placement="top"
      class="filters"
      @submit.prevent="search"
    >
      <n-form-item
        :label="t('audit.time')"
        class="wide"
      >
        <n-date-picker
          v-model:value="form.range"
          type="datetimerange"
          clearable
        />
      </n-form-item>
      <n-form-item
        v-if="showTenantFilter"
        :label="t('audit.tenant')"
      >
        <n-select
          v-model:value="form.tenant_id"
          :options="tenantOptions"
          :placeholder="t('common.all')"
          clearable
          filterable
          @update:value="form.site_id = null"
        />
      </n-form-item>
      <n-form-item :label="t('audit.site')">
        <n-select
          v-model:value="form.site_id"
          :options="siteOptions"
          :placeholder="t('common.all')"
          clearable
          filterable
        />
      </n-form-item>
      <n-form-item :label="t('audit.actor')">
        <n-input
          v-model:value="form.actor"
          :placeholder="t('audit.actorPlaceholder')"
          clearable
        />
      </n-form-item>
      <n-form-item :label="t('audit.category')">
        <n-select
          v-model:value="form.action_prefix"
          :options="categoryOptions"
          :placeholder="t('common.all')"
          clearable
        />
      </n-form-item>
      <n-form-item :label="t('audit.action')">
        <n-input
          v-model:value="form.action"
          :placeholder="t('audit.actionPlaceholder')"
          clearable
        />
      </n-form-item>
      <n-form-item :label="t('audit.result')">
        <n-select
          v-model:value="form.result"
          :options="resultOptions"
          :placeholder="t('common.all')"
          clearable
        />
      </n-form-item>
      <n-form-item :label="t('audit.traceId')">
        <n-input
          v-model:value="form.trace_id"
          clearable
        />
      </n-form-item>
      <n-form-item
        :label="t('audit.includeAccess')"
        :show-feedback="false"
        class="wide access"
      >
        <n-space
          vertical
          size="small"
        >
          <n-switch v-model:value="form.include_access_logs" />
          <n-text
            depth="3"
            class="crx-help"
          >
            {{ t('audit.includeAccessHint') }}
          </n-text>
        </n-space>
      </n-form-item>
    </n-form>

    <n-space
      v-if="form.actor_user_id || form.object_id"
      align="center"
      class="gap"
    >
      <n-tag
        v-if="form.actor_user_id"
        closable
        @close="form.actor_user_id = null"
      >
        {{ t('audit.actor') }}: {{ form.actor_user_id }}
      </n-tag>
      <n-tag
        v-if="form.object_id"
        closable
        @close="form.object_id = null; form.object_type = null"
      >
        {{ t('audit.object') }}: {{ form.object_type }} · {{ form.object_id }}
      </n-tag>
    </n-space>

    <n-alert
      v-if="error"
      type="error"
      :show-icon="false"
      class="gap"
    >
      {{ error }}
    </n-alert>

    <!-- Apply / clear sit with 欄位 above the table (owner's request 2026-12-13). -->
    <div
      class="crx-table-tools"
      data-testid="table-tools"
    >
      <n-button
        type="primary"
        :loading="loading"
        @click="search"
      >
        {{ t('common.apply') }}
      </n-button>
      <action-button @click="clearFilters">
        {{ t('common.reset') }}
      </action-button>
      <table-column-settings
        :controller="columnsCtl"
        :warnings="exportWarnings"
      />
    </div>
    <n-data-table
      :columns="columnsCtl.tableColumns.value"
      :data="items"
      :loading="loading"
      :row-key="(row: AuditLog) => row.id"
      :row-props="rowProps"
      :scroll-x="columnsCtl.scrollX.value"
      table-layout="fixed"
      size="small"
      :single-line="true"
      :data-table-key="columnsCtl.tableKey"
    >
      <template #empty>
        {{ t('audit.empty') }}
      </template>
    </n-data-table>
    <n-space
      justify="center"
      class="more"
    >
      <action-button
        v-if="nextBeforeId !== null"
        :loading="loading"
        @click="loadMore"
      >
        {{ t('audit.loadMore') }}
      </action-button>
      <n-text
        v-else-if="items.length"
        depth="3"
        class="crx-help"
      >
        {{ t('audit.end') }}
      </n-text>
    </n-space>
  </n-card>

  <n-drawer
    v-model:show="showDetail"
    width="min(560px, 100vw)"
    placement="right"
    class="detail-drawer"
  >
    <n-drawer-content
      v-if="selected"
      :title="labels.action(selected.action)"
      closable
    >
      <n-descriptions
        :column="1"
        label-placement="left"
        size="small"
      >
        <n-descriptions-item label="ID">
          <span class="crx-mono">{{ selected.id }}</span>
        </n-descriptions-item>
        <n-descriptions-item :label="t('audit.time')">
          {{ labels.dateTime(selected.ts) }}
        </n-descriptions-item>
        <n-descriptions-item :label="t('audit.action')">
          <code class="crx-mono">{{ selected.action }}</code>
        </n-descriptions-item>
        <n-descriptions-item :label="t('audit.result')">
          <status-badge
            :status="selected.result === 'success' ? 'valid' : 'urgent'"
            :label="selected.result === 'success' ? t('audit.success') : t('audit.failure')"
          />
        </n-descriptions-item>
        <n-descriptions-item :label="t('audit.reason')">
          {{ selected.reason ?? t('common.none') }}
        </n-descriptions-item>
        <n-descriptions-item :label="t('audit.tenant')">
          {{ scopeText(selected) }}
        </n-descriptions-item>
        <n-descriptions-item :label="t('audit.actor')">
          {{ selected.actor_user_id ? selected.actor_label : t('audit.system') }}
          <action-button
            v-if="selected.actor_user_id"
            size="tiny"
            class="actor-filter"
            @click="onlyActor(selected)"
          >
            {{ t('audit.filterByActor') }}
          </action-button>
        </n-descriptions-item>
        <n-descriptions-item :label="t('audit.sourceIp')">
          <span class="crx-mono">{{ selected.source_ip ?? t('common.none') }}</span>
        </n-descriptions-item>
        <n-descriptions-item :label="t('audit.object')">
          {{ objectText(selected) }}
        </n-descriptions-item>
        <n-descriptions-item :label="t('audit.traceId')">
          <code class="crx-mono">{{ selected.trace_id ?? t('common.none') }}</code>
        </n-descriptions-item>
      </n-descriptions>
      <n-text
        strong
        class="details-title"
      >
        {{ t('audit.details') }}
      </n-text>
      <pre class="json">{{ JSON.stringify(selected.details, null, 2) }}</pre>
    </n-drawer-content>
  </n-drawer>
</template>

<style scoped>
.actor-filter {
  margin-left: var(--space-2);
}

.filters {
  display: grid;
  grid-template-columns: repeat(auto-fill, minmax(min(200px, 100%), 1fr));
  column-gap: var(--space-3);
}

.filters .wide {
  grid-column: span 2;
}

@media (max-width: 640px) {
  .filters .wide {
    grid-column: span 1;
  }
}

.filters .access {
  margin-bottom: var(--space-4);
}

.gap {
  margin-bottom: var(--space-3);
}

.more {
  margin-top: var(--space-3);
}

.json {
  margin: 0;
  padding: var(--space-3);
  overflow-x: auto;
  white-space: pre-wrap;
  word-break: break-all;
  font-family: var(--font-mono);
  font-size: var(--type-code-size);
  line-height: var(--type-code-line);
  border: 1px solid var(--hairline);
  border-radius: var(--radius-sm);
  background: var(--bg-200);
}

.details-title {
  display: block;
  margin: var(--space-4) 0 var(--space-2);
}
</style>
