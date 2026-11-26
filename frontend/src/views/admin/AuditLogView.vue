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
  type DataTableColumns,
  type SelectOption,
} from 'naive-ui'
import { computed, h, onMounted, ref } from 'vue'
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
import StatusBadge from '@/components/StatusBadge.vue'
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
    const name = await auditApi.exportCsv(applied.value)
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

const columns = computed<DataTableColumns<AuditLog>>(() => [
  { title: t('audit.time'), key: 'ts', width: 190, render: (row) => labels.dateTime(row.ts) },
  { title: t('audit.tenant'), key: 'scope', ellipsis: { tooltip: true }, render: scopeText },
  {
    title: t('audit.actor'),
    key: 'actor_label',
    render: (row) => (row.actor_user_id ? row.actor_label : t('audit.system')),
  },
  {
    title: t('audit.action'),
    key: 'action',
    render: (row) =>
      h(NTooltip, null, {
        trigger: () => labels.action(row.action),
        default: () => row.action,
      }),
  },
  { title: t('audit.object'), key: 'object', ellipsis: { tooltip: true }, render: objectText },
  {
    title: t('audit.result'),
    key: 'result',
    width: 100,
    render: (row) =>
      row.result === 'success'
        ? h(StatusBadge, { status: 'valid', label: t('audit.success') })
        : h(StatusBadge, { status: 'urgent', label: t('audit.failure') }),
  },
  { title: t('audit.reason'), key: 'reason', ellipsis: { tooltip: true } },
  {
    title: t('audit.sourceIp'),
    key: 'source_ip',
    render: (row) => (row.source_ip ? h('span', { class: 'crx-mono' }, row.source_ip) : null),
  },
])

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
  <n-card :title="t('audit.title')">
    <template #header-extra>
      <n-button
        :loading="exporting"
        @click="exportCsv"
      >
        {{ t('audit.export') }}
      </n-button>
    </template>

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
      align="center"
      class="gap"
    >
      <n-button
        type="primary"
        :loading="loading"
        @click="search"
      >
        {{ t('common.apply') }}
      </n-button>
      <n-button @click="clearFilters">
        {{ t('common.reset') }}
      </n-button>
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

    <n-data-table
      :columns="columns"
      :data="items"
      :loading="loading"
      :row-key="(row: AuditLog) => row.id"
      :row-props="rowProps"
      :scroll-x="1100"
      size="small"
      :single-line="true"
    >
      <template #empty>
        {{ t('audit.empty') }}
      </template>
    </n-data-table>
    <n-space
      justify="center"
      class="more"
    >
      <n-button
        v-if="nextBeforeId !== null"
        :loading="loading"
        @click="loadMore"
      >
        {{ t('audit.loadMore') }}
      </n-button>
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
          <n-button
            v-if="selected.actor_user_id"
            text
            size="small"
            type="primary"
            @click="onlyActor(selected)"
          >
            {{ t('audit.filterByActor') }}
          </n-button>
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
.filters {
  display: grid;
  grid-template-columns: repeat(auto-fill, minmax(min(200px, 100%), 1fr));
  column-gap: 12px;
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
  margin-bottom: 16px;
}

.gap {
  margin-bottom: 12px;
}

.more {
  margin-top: 12px;
}

.json {
  margin: 0;
  padding: 12px;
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
  margin: 16px 0 8px;
}
</style>
