<script setup lang="ts">
import {
  NAlert,
  NButton,
  NCard,
  NDataTable,
  NForm,
  NFormItem,
  NInput,
  NInputNumber,
  NModal,
  NSpace,
  useMessage,
} from 'naive-ui'
import { computed, onMounted, ref } from 'vue'
import { useI18n } from 'vue-i18n'
import { useRouter } from 'vue-router'

import {
  DEFAULT_URGENT_DAYS,
  sitesApi,
  tenantsApi,
  type Tenant,
  type TenantInput,
} from '@/api/tenants'
import ActionButton from '@/components/ActionButton.vue'
import PageHeader from '@/components/PageHeader.vue'
import TableColumnSettings from '@/components/table-columns/TableColumnSettings.vue'
import {
  useTableColumns,
  type TableColumnDef,
} from '@/components/table-columns/useTableColumns'
import { tableLink } from '@/components/TableLink'
import { useApiError } from '@/composables/useApiError'
import { useLabels } from '@/composables/useLabels'
import { useListQuery } from '@/composables/useListQuery'
import { useAuthStore } from '@/stores/auth'

const { t } = useI18n()
const router = useRouter()
const message = useMessage()
const auth = useAuthStore()
const describe = useApiError()
const labels = useLabels()

const tenants = ref<Tenant[]>([])
const siteCounts = ref<Record<string, number>>({})
const loading = ref(false)
const error = ref<string | null>(null)

const canCreate = computed(() => auth.can('tenant.create', 'platform'))

// The page and the search words (UI v2 WP-5, W5-Q3 A) are kept in the URL query, so going
// back to the list, or the global search's "view all", opens the same list.
const list = useListQuery<{ q: string | null }>({ q: null })
const filters = list.filters
const pagination = computed(() => ({
  page: list.page.value,
  pageSize: list.pageSize.value,
  onUpdatePage: (page: number) => {
    list.page.value = page
    list.commit()
  },
}))

async function load(): Promise<void> {
  loading.value = true
  error.value = null
  try {
    const [found, sites] = await Promise.all([
      tenantsApi.list(filters.value.q?.trim() || null),
      sitesApi.list(),
    ])
    tenants.value = found
    const counts: Record<string, number> = {}
    for (const site of sites) counts[site.tenant_id] = (counts[site.tenant_id] ?? 0) + 1
    siteCounts.value = counts
  } catch (e) {
    error.value = describe(e)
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

// One line per row (see PasswordPoliciesView); the name is pinned left (column settings).
const columnDefs = (): TableColumnDef<Tenant>[] => [
  {
    key: 'name',
    title: t('tenants.name'),
    defaultVisible: true,
    defaultWidth: 200,
    pin: 'start',
    ellipsis: true,
    render: (row) => tableLink({ name: 'tenant-detail', params: { id: row.id } }, row.name),
  },
  {
    key: 'contact',
    title: t('tenants.contact'),
    defaultVisible: true,
    defaultWidth: 240,
    ellipsis: true,
    render: (row) => row.contact ?? '',
  },
  {
    key: 'sites',
    title: t('tenants.sites'),
    defaultVisible: true,
    defaultWidth: 90,
    align: 'right',
    className: 'crx-num crx-nowrap',
    render: (row) => String(siteCounts.value[row.id] ?? 0),
  },
  {
    key: 'expiry_threshold_days',
    title: t('tenants.expiryDays'),
    defaultVisible: true,
    defaultWidth: 150,
    align: 'right',
    className: 'crx-num crx-nowrap',
    render: (row) => String(row.expiry_threshold_days),
  },
  {
    key: 'expiry_urgent_days',
    title: t('tenants.urgentDays'),
    defaultVisible: true,
    defaultWidth: 150,
    align: 'right',
    className: 'crx-num crx-nowrap',
    render: (row) => String(row.expiry_urgent_days),
  },
  {
    key: 'created_at',
    title: t('common.createdAt'),
    defaultVisible: true,
    defaultWidth: 180,
    ellipsis: true,
    render: (row) => labels.dateTime(row.created_at),
  },
]

const columnsCtl = useTableColumns<Tenant>('tenants', columnDefs, (e) =>
  message.error(t('preferences.saveFailed', { error: describe(e) })),
)

// --- create ------------------------------------------------------------------------------

const showCreate = ref(false)
const emptyForm = (): TenantInput => ({
  name: '',
  contact: null,
  expiry_threshold_days: 30,
  expiry_urgent_days: DEFAULT_URGENT_DAYS,
})
const form = ref<TenantInput>(emptyForm())
const formError = ref<string | null>(null)
const saving = ref(false)

function openCreate(): void {
  form.value = emptyForm()
  formError.value = null
  showCreate.value = true
}

async function create(): Promise<void> {
  saving.value = true
  formError.value = null
  try {
    const created = await tenantsApi.create({
      name: form.value.name.trim(),
      contact: form.value.contact?.trim() || null,
      expiry_threshold_days: form.value.expiry_threshold_days,
      expiry_urgent_days: form.value.expiry_urgent_days,
    })
    showCreate.value = false
    message.success(t('common.saved'))
    await router.push({ name: 'tenant-detail', params: { id: created.id } })
  } catch (e) {
    formError.value = describe(e)
  } finally {
    saving.value = false
  }
}

onMounted(load)
</script>

<template>
  <page-header :title="t('tenants.title')">
    <n-button
      v-if="canCreate"
      type="primary"
      @click="openCreate"
    >
      {{ t('tenants.create') }}
    </n-button>
  </page-header>
  <n-card>
    <n-alert
      v-if="error"
      type="error"
      :show-icon="false"
      class="gap"
    >
      {{ error }}
    </n-alert>
    <n-form
      id="tenant-filters"
      inline
      :show-feedback="false"
      :show-label="false"
      class="filters"
      @submit.prevent="search"
    >
      <n-form-item>
        <n-input
          v-model:value="filters.q"
          :placeholder="t('tenants.searchPlaceholder')"
          :maxlength="200"
          clearable
          class="search"
        />
      </n-form-item>
    </n-form>
    <div class="crx-table-tools">
      <n-button
        type="primary"
        attr-type="submit"
        form="tenant-filters"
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
      :data="tenants"
      :loading="loading"
      :row-key="(row: Tenant) => row.id"
      :pagination="pagination"
      :scroll-x="columnsCtl.scrollX.value"
      table-layout="fixed"
      :data-table-key="columnsCtl.tableKey"
    >
      <template #empty>
        {{ t('tenants.empty') }}
      </template>
    </n-data-table>
  </n-card>

  <n-modal
    v-model:show="showCreate"
    preset="card"
    :title="t('tenants.create')"
    class="form-modal"
  >
    <n-form @submit.prevent="create">
      <n-alert
        v-if="formError"
        type="error"
        :show-icon="false"
        class="gap"
      >
        {{ formError }}
      </n-alert>
      <n-form-item :label="t('tenants.name')">
        <n-input
          v-model:value="form.name"
          :maxlength="200"
        />
      </n-form-item>
      <n-form-item :label="t('tenants.contact')">
        <n-input
          v-model:value="form.contact"
          type="textarea"
          :maxlength="2000"
          :autosize="{ minRows: 2 }"
        />
      </n-form-item>
      <n-form-item
        :label="t('tenants.expiryDays')"
        :feedback="t('tenants.expiryDaysHint')"
      >
        <n-input-number
          v-model:value="form.expiry_threshold_days"
          :min="1"
          :max="365"
        />
      </n-form-item>
      <n-form-item
        :label="t('tenants.urgentDays')"
        :feedback="t('tenants.urgentDaysHint')"
      >
        <n-input-number
          v-model:value="form.expiry_urgent_days"
          :min="1"
          :max="form.expiry_threshold_days || 365"
        />
      </n-form-item>
      <n-space justify="end">
        <action-button @click="showCreate = false">
          {{ t('common.cancel') }}
        </action-button>
        <n-button
          type="primary"
          attr-type="submit"
          :loading="saving"
          :disabled="!form.name.trim()"
        >
          {{ t('common.create') }}
        </n-button>
      </n-space>
    </n-form>
  </n-modal>
</template>

<style scoped>
.gap {
  margin-bottom: var(--space-3);
}

.filters {
  margin-bottom: var(--space-4);
}

.search {
  width: min(320px, calc(100vw - 64px));
}
</style>
