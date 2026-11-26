<script setup lang="ts">
import {
  NAlert,
  NButton,
  NCard,
  NCheckbox,
  NDataTable,
  NForm,
  NFormItem,
  NInput,
  NModal,
  NSelect,
  NSpace,
  NTag,
  useMessage,
  type DataTableColumns,
  type SelectOption,
} from 'naive-ui'
import { computed, h, onMounted, ref } from 'vue'
import { useI18n } from 'vue-i18n'
import { useRouter } from 'vue-router'

import { tenantsApi, type Tenant } from '@/api/tenants'
import { usersApi, type UserCreateInput, type UserListItem } from '@/api/users'
import StatusBadge from '@/components/StatusBadge.vue'
import { tableLink } from '@/components/TableLink'
import { useApiError } from '@/composables/useApiError'
import { useLabels } from '@/composables/useLabels'
import { useAuthStore } from '@/stores/auth'

const PLATFORM = '__platform__'

const { t } = useI18n()
const router = useRouter()
const message = useMessage()
const auth = useAuthStore()
const describe = useApiError()
const labels = useLabels()

const users = ref<UserListItem[]>([])
const tenants = ref<Tenant[]>([])
const loading = ref(false)
const error = ref<string | null>(null)

const tenantName = computed(() => new Map(tenants.value.map((x) => [x.id, x.name])))
const seesPlatform = computed(() => auth.isPlatform('user.read'))

// --- filters ---------------------------------------------------------------------------

const q = ref('')
const tenantFilter = ref<string | null>(null)
const statusFilter = ref<'active' | 'inactive' | null>(null)

const tenantOptions = computed<SelectOption[]>(() => [
  ...(seesPlatform.value ? [{ label: t('users.platformAccount'), value: PLATFORM }] : []),
  ...tenants.value.map((x) => ({ label: x.name, value: x.id })),
])
const statusOptions = computed<SelectOption[]>(() => [
  { label: t('users.active'), value: 'active' },
  { label: t('users.inactive'), value: 'inactive' },
])

async function load(): Promise<void> {
  loading.value = true
  error.value = null
  try {
    users.value = await usersApi.list({
      q: q.value.trim() || null,
      tenant_id: tenantFilter.value && tenantFilter.value !== PLATFORM ? tenantFilter.value : null,
      platform: tenantFilter.value === PLATFORM,
      is_active: statusFilter.value === null ? null : statusFilter.value === 'active',
    })
  } catch (e) {
    error.value = describe(e)
  } finally {
    loading.value = false
  }
}

function clearFilters(): void {
  q.value = ''
  tenantFilter.value = null
  statusFilter.value = null
  void load()
}

// --- table -----------------------------------------------------------------------------

function isLocked(user: UserListItem): boolean {
  return user.locked_until !== null && new Date(user.locked_until) > new Date()
}

const columns = computed<DataTableColumns<UserListItem>>(() => [
  {
    title: t('users.username'),
    key: 'username',
    render: (row) => tableLink({ name: 'user-detail', params: { id: row.id } }, row.username),
  },
  { title: t('users.displayName'), key: 'display_name' },
  {
    title: t('users.tenant'),
    key: 'tenant',
    render: (row) =>
      row.tenant_id === null
        ? t('users.platformAccount')
        : (tenantName.value.get(row.tenant_id) ?? row.tenant_id),
  },
  {
    title: t('users.roles'),
    key: 'roles',
    render: (row) =>
      h(NSpace, { size: 4 }, () =>
        row.roles.map((r) => h(NTag, { size: 'small', key: r.id }, () => labels.role(r.role))),
      ),
  },
  {
    title: t('users.status'),
    key: 'status',
    // One primary badge per row: disabled outranks locked, locked outranks active.
    render: (row) => {
      if (!row.is_active) return h(StatusBadge, { status: 'unknown', label: t('users.inactive') })
      if (isLocked(row)) return h(StatusBadge, { status: 'urgent', label: t('users.locked') })
      return h(StatusBadge, { status: 'valid', label: t('users.active') })
    },
  },
  {
    title: t('users.totp'),
    key: 'totp',
    render: (row) => (row.totp_enabled ? t('common.yes') : t('common.no')),
  },
  {
    title: t('users.lastLogin'),
    key: 'last_login_at',
    render: (row) => (row.last_login_at ? labels.dateTime(row.last_login_at) : t('users.never')),
  },
])

// --- create ----------------------------------------------------------------------------

/** Where the caller may create accounts: platform (null) and/or specific tenants. */
const creatableScopes = computed<SelectOption[]>(() => [
  ...(auth.can('user.manage', { tenantId: null })
    ? [{ label: t('users.platformAccount'), value: PLATFORM }]
    : []),
  ...tenants.value
    .filter((x) => auth.can('user.manage', { tenantId: x.id }))
    .map((x) => ({ label: x.name, value: x.id })),
])
const canCreate = computed(() => creatableScopes.value.length > 0)

const showCreate = ref(false)
const createScope = ref<string | null>(null)
const form = ref<Omit<UserCreateInput, 'tenant_id'>>(emptyForm())
const formError = ref<string | null>(null)
const saving = ref(false)

function emptyForm(): Omit<UserCreateInput, 'tenant_id'> {
  return {
    username: '',
    password: '',
    display_name: null,
    email: null,
    can_edit_own_trusted_ips: false,
  }
}

function openCreate(): void {
  form.value = emptyForm()
  const first = creatableScopes.value.find((o) => o.value !== PLATFORM) ?? creatableScopes.value[0]
  createScope.value = (first?.value as string | undefined) ?? null
  formError.value = null
  showCreate.value = true
}

async function create(): Promise<void> {
  saving.value = true
  formError.value = null
  try {
    const created = await usersApi.create({
      ...form.value,
      username: form.value.username.trim(),
      display_name: form.value.display_name?.trim() || null,
      email: form.value.email?.trim() || null,
      tenant_id: createScope.value === PLATFORM ? null : createScope.value,
    })
    showCreate.value = false
    message.success(t('users.createdDone'))
    await router.push({ name: 'user-detail', params: { id: created.id }, query: { tab: 'roles' } })
  } catch (e) {
    formError.value = describe(e)
  } finally {
    saving.value = false
  }
}

onMounted(async () => {
  try {
    tenants.value = await tenantsApi.list()
  } catch (e) {
    error.value = describe(e)
  }
  await load()
})
</script>

<template>
  <n-card :title="t('users.title')">
    <template #header-extra>
      <n-button
        v-if="canCreate"
        type="primary"
        @click="openCreate"
      >
        {{ t('users.create') }}
      </n-button>
    </template>

    <n-form
      inline
      class="filters"
      @submit.prevent="load"
    >
      <n-form-item>
        <n-input
          v-model:value="q"
          :placeholder="t('users.searchPlaceholder')"
          clearable
          class="search"
        />
      </n-form-item>
      <n-form-item v-if="tenantOptions.length > 1">
        <n-select
          v-model:value="tenantFilter"
          :options="tenantOptions"
          :placeholder="t('users.allTenants')"
          clearable
          class="select"
        />
      </n-form-item>
      <n-form-item>
        <n-select
          v-model:value="statusFilter"
          :options="statusOptions"
          :placeholder="t('users.allStatus')"
          clearable
          class="select"
        />
      </n-form-item>
      <n-form-item>
        <n-space>
          <n-button
            type="primary"
            attr-type="submit"
          >
            {{ t('common.search') }}
          </n-button>
          <n-button @click="clearFilters">
            {{ t('common.reset') }}
          </n-button>
        </n-space>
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
    <n-data-table
      size="small"
      :single-line="true"
      :columns="columns"
      :data="users"
      :loading="loading"
      :row-key="(row: UserListItem) => row.id"
      :pagination="{ pageSize: 20 }"
      :scroll-x="960"
    />
  </n-card>

  <n-modal
    v-model:show="showCreate"
    preset="card"
    :title="t('users.create')"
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
      <n-form-item :label="t('users.tenant')">
        <n-select
          v-model:value="createScope"
          :options="creatableScopes"
        />
      </n-form-item>
      <n-form-item :label="t('users.username')">
        <n-input
          v-model:value="form.username"
          :maxlength="150"
          autocomplete="off"
        />
      </n-form-item>
      <n-form-item :label="t('users.displayName')">
        <n-input
          v-model:value="form.display_name"
          :maxlength="200"
        />
      </n-form-item>
      <n-form-item :label="t('users.email')">
        <n-input
          v-model:value="form.email"
          autocomplete="off"
        />
      </n-form-item>
      <n-form-item
        :label="t('users.initialPassword')"
        :feedback="t('users.initialPasswordHint')"
      >
        <n-input
          v-model:value="form.password"
          type="password"
          show-password-on="click"
          autocomplete="new-password"
        />
      </n-form-item>
      <n-form-item>
        <n-checkbox v-model:checked="form.can_edit_own_trusted_ips">
          {{ t('users.canEditOwnIps') }}
        </n-checkbox>
      </n-form-item>
      <n-space justify="end">
        <n-button @click="showCreate = false">
          {{ t('common.cancel') }}
        </n-button>
        <n-button
          type="primary"
          attr-type="submit"
          :loading="saving"
          :disabled="!form.username.trim() || !form.password || createScope === null"
        >
          {{ t('common.create') }}
        </n-button>
      </n-space>
    </n-form>
  </n-modal>
</template>

<style scoped>
.filters {
  flex-wrap: wrap;
}

.search {
  width: min(280px, calc(100vw - 64px));
}

.select {
  width: 200px;
}

.gap {
  margin-bottom: 12px;
}
</style>
