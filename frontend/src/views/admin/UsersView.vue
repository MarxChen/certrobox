<script setup lang="ts">
import {
  NAlert,
  NButton,
  NCard,
  NDataTable,
  NForm,
  NFormItem,
  NInput,
  NSelect,
  NSpace,
  NTag,
  useMessage,
  type DataTableColumns,
  type SelectOption,
} from 'naive-ui'
import { computed, h, onMounted, ref } from 'vue'
import { useI18n } from 'vue-i18n'

import { tenantsApi, type Tenant } from '@/api/tenants'
import { usersApi, type UserListItem } from '@/api/users'
import StatusBadge from '@/components/StatusBadge.vue'
import { tableLink } from '@/components/TableLink'
import { tableButton } from '@/components/tableButton'
import UserCreateDialog from '@/components/UserCreateDialog.vue'
import { useApiError } from '@/composables/useApiError'
import { useLabels } from '@/composables/useLabels'
import { useAuthStore } from '@/stores/auth'

const PLATFORM = '__platform__'

const { t } = useI18n()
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

// One line per row (see PasswordPoliciesView): text truncates with a tooltip, the rest never
// wraps; widths fit the usual content, and the table scrolls below their sum.
const ONE_LINE = { ellipsis: { tooltip: true } } as const
const NO_WRAP = { className: 'crx-nowrap' } as const

const columns = computed<DataTableColumns<UserListItem>>(() => [
  {
    title: t('users.username'),
    key: 'username',
    width: 160,
    ...ONE_LINE,
    render: (row) => tableLink({ name: 'user-detail', params: { id: row.id } }, row.username),
  },
  { title: t('users.displayName'), key: 'display_name', width: 160, ...ONE_LINE },
  {
    title: t('users.tenant'),
    key: 'tenant',
    width: 140,
    ...ONE_LINE,
    render: (row) =>
      row.tenant_id === null
        ? t('users.platformAccount')
        : (tenantName.value.get(row.tenant_id) ?? row.tenant_id),
  },
  {
    title: t('users.roles'),
    key: 'roles',
    width: 220,
    ...ONE_LINE,
    render: (row) =>
      h(NSpace, { size: 4, wrap: false }, () =>
        row.roles.map((r) => h(NTag, { size: 'small', key: r.id }, () => labels.role(r.role))),
      ),
  },
  {
    title: t('users.status'),
    key: 'status',
    width: 110,
    ...NO_WRAP,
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
    width: 110,
    ...NO_WRAP,
    render: (row) => (row.totp_enabled ? t('common.yes') : t('common.no')),
  },
  {
    title: t('users.lastLogin'),
    key: 'last_login_at',
    width: 170,
    ...ONE_LINE,
    render: (row) => (row.last_login_at ? labels.dateTime(row.last_login_at) : t('users.never')),
  },
  {
    title: t('common.actions'),
    key: 'actions',
    width: 130,
    ...NO_WRAP,
    render: (row) =>
      auth.can('user.manage', { tenantId: row.tenant_id })
        ? h(NSpace, { size: 4, wrap: false }, () => [
            tableButton(t('users.copyUser'), () => openCopy(row), {
              ariaLabel: t('users.copyUserLabel', { name: row.username }),
            }),
            isLocked(row)
              ? tableButton(t('users.unlock'), () => void unlock(row), {
                  ariaLabel: t('users.unlockLabel', { name: row.username }),
                })
              : null,
          ])
        : null,
  },
])

const scrollX = computed(() =>
  columns.value.reduce((sum, c) => sum + ('width' in c && typeof c.width === 'number' ? c.width : 0), 0),
)

// --- create / copy / unlock ------------------------------------------------------------

const canCreate = computed(
  () =>
    auth.can('user.manage', { tenantId: null }) ||
    tenants.value.some((x) => auth.can('user.manage', { tenantId: x.id })),
)

const showCreate = ref(false)
/** The account being copied (null: a blank new user). */
const copySource = ref<UserListItem | null>(null)

function openCreate(): void {
  copySource.value = null
  showCreate.value = true
}

function openCopy(user: UserListItem): void {
  copySource.value = user
  showCreate.value = true
}

async function unlock(user: UserListItem): Promise<void> {
  try {
    await usersApi.unlock(user.id)
    message.success(t('users.unlockDone', { name: user.username }))
    await load()
  } catch (e) {
    message.error(describe(e))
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
      :scroll-x="scrollX"
      table-layout="fixed"
    />
  </n-card>

  <user-create-dialog
    v-model:show="showCreate"
    :source="copySource"
    @created="load"
  />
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
