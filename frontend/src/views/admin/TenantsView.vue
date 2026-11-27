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
  type DataTableColumns,
} from 'naive-ui'
import { computed, onMounted, ref } from 'vue'
import { useI18n } from 'vue-i18n'
import { useRouter } from 'vue-router'

import { sitesApi, tenantsApi, type Tenant, type TenantInput } from '@/api/tenants'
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

// The page is kept in the URL query, so going back to the list reopens the same page.
const list = useListQuery({})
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
    const [list, sites] = await Promise.all([tenantsApi.list(), sitesApi.list()])
    tenants.value = list
    const counts: Record<string, number> = {}
    for (const site of sites) counts[site.tenant_id] = (counts[site.tenant_id] ?? 0) + 1
    siteCounts.value = counts
  } catch (e) {
    error.value = describe(e)
  } finally {
    loading.value = false
  }
}

const columns = computed<DataTableColumns<Tenant>>(() => [
  {
    title: t('tenants.name'),
    key: 'name',
    render: (row) => tableLink({ name: 'tenant-detail', params: { id: row.id } }, row.name),
  },
  { title: t('tenants.contact'), key: 'contact', ellipsis: { tooltip: true } },
  {
    title: t('tenants.sites'),
    key: 'sites',
    align: 'right',
    className: 'crx-num',
    render: (row) => String(siteCounts.value[row.id] ?? 0),
  },
  {
    title: t('tenants.expiryDays'),
    key: 'expiry_threshold_days',
    align: 'right',
    className: 'crx-num',
  },
  { title: t('common.createdAt'), key: 'created_at', render: (row) => labels.dateTime(row.created_at) },
])

// --- create ------------------------------------------------------------------------------

const showCreate = ref(false)
const form = ref<TenantInput>({ name: '', contact: null, expiry_threshold_days: 30 })
const formError = ref<string | null>(null)
const saving = ref(false)

function openCreate(): void {
  form.value = { name: '', contact: null, expiry_threshold_days: 30 }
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
  <n-card :title="t('tenants.title')">
    <template #header-extra>
      <n-button
        v-if="canCreate"
        type="primary"
        @click="openCreate"
      >
        {{ t('tenants.create') }}
      </n-button>
    </template>
    <n-alert
      v-if="error"
      type="error"
      :show-icon="false"
      class="gap"
    >
      {{ error }}
    </n-alert>
    <n-data-table
      size="small"
      :single-line="true"
      :columns="columns"
      :data="tenants"
      :loading="loading"
      :row-key="(row: Tenant) => row.id"
      :pagination="pagination"
      :scroll-x="720"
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
      <n-space justify="end">
        <n-button @click="showCreate = false">
          {{ t('common.cancel') }}
        </n-button>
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
  margin-bottom: 12px;
}
</style>
