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
  type SelectOption,
} from 'naive-ui'
import { computed, h, onMounted, ref } from 'vue'
import { useI18n } from 'vue-i18n'

import { tenantsApi, type Tenant } from '@/api/tenants'
import { usersApi, type UserListItem } from '@/api/users'
import ActionButton from '@/components/ActionButton.vue'
import PageHeader from '@/components/PageHeader.vue'
import StatusBadge from '@/components/StatusBadge.vue'
import TableColumnSettings from '@/components/table-columns/TableColumnSettings.vue'
import {
  useTableColumns,
  type TableColumnDef,
} from '@/components/table-columns/useTableColumns'
import { tableLink } from '@/components/TableLink'
import { tableButton } from '@/components/tableButton'
import UserCreateDialog from '@/components/UserCreateDialog.vue'
import { useApiError } from '@/composables/useApiError'
import { useLabels } from '@/composables/useLabels'
import { useListQuery } from '@/composables/useListQuery'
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

// --- filters (kept in the URL query, so going back to the list restores them) ----------

const list = useListQuery<{ q: string; tenant: string | null; status: string | null }>({
  q: '',
  tenant: null,
  status: null,
})
const filters = list.filters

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
  const { q, tenant, status } = filters.value
  try {
    users.value = await usersApi.list({
      q: q.trim() || null,
      tenant_id: tenant && tenant !== PLATFORM ? tenant : null,
      platform: tenant === PLATFORM,
      is_active: status === 'active' ? true : status === 'inactive' ? false : null,
    })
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

const pagination = computed(() => ({
  page: list.page.value,
  pageSize: list.pageSize.value,
  onUpdatePage: (page: number) => {
    list.page.value = page
    list.commit()
  },
}))

// --- table -----------------------------------------------------------------------------

function isLocked(user: UserListItem): boolean {
  return user.locked_until !== null && new Date(user.locked_until) > new Date()
}

// One line per row (see PasswordPoliciesView): text truncates with a tooltip, the rest never
// wraps; widths fit the usual content, and the table scrolls below their sum. The account
// column is pinned left and the actions right (column settings, M1d component).
const NO_WRAP = 'crx-nowrap'

const columnDefs = (): TableColumnDef<UserListItem>[] => [
  {
    key: 'username',
    title: t('users.username'),
    defaultVisible: true,
    defaultWidth: 160,
    pin: 'start',
    ellipsis: true,
    render: (row) => tableLink({ name: 'user-detail', params: { id: row.id } }, row.username),
  },
  {
    key: 'display_name',
    title: t('users.displayName'),
    defaultVisible: true,
    defaultWidth: 160,
    ellipsis: true,
    render: (row) => row.display_name ?? '',
  },
  {
    key: 'account_type',
    title: t('users.accountType'),
    defaultVisible: true,
    defaultWidth: 110,
    className: NO_WRAP,
    render: (row) => h(NTag, { size: 'small' }, () => t(`users.accountTypes.${row.account_type}`)),
  },
  {
    key: 'tenant',
    title: t('users.tenant'),
    defaultVisible: true,
    defaultWidth: 140,
    ellipsis: true,
    render: (row) =>
      row.tenant_id === null
        ? t('users.platformAccount')
        : (tenantName.value.get(row.tenant_id) ?? row.tenant_id),
  },
  {
    key: 'roles',
    title: t('users.roles'),
    defaultVisible: true,
    defaultWidth: 220,
    ellipsis: true,
    render: (row) =>
      h(NSpace, { size: 4, wrap: false }, () =>
        row.roles.map((r) => h(NTag, { size: 'small', key: r.id }, () => labels.role(r.role))),
      ),
  },
  {
    key: 'status',
    title: t('users.status'),
    defaultVisible: true,
    defaultWidth: 110,
    className: NO_WRAP,
    // One primary badge per row: disabled outranks locked, locked outranks active.
    render: (row) => {
      if (!row.is_active) return h(StatusBadge, { status: 'unknown', label: t('users.inactive') })
      if (isLocked(row)) return h(StatusBadge, { status: 'urgent', label: t('users.locked') })
      return h(StatusBadge, { status: 'valid', label: t('users.active') })
    },
  },
  {
    key: 'totp',
    title: t('users.totp'),
    defaultVisible: true,
    defaultWidth: 110,
    className: NO_WRAP,
    render: (row) => (row.totp_enabled ? t('common.yes') : t('common.no')),
  },
  {
    key: 'last_login_at',
    title: t('users.lastLogin'),
    defaultVisible: true,
    defaultWidth: 170,
    ellipsis: true,
    render: (row) => (row.last_login_at ? labels.dateTime(row.last_login_at) : t('users.never')),
  },
  {
    key: 'actions',
    title: t('common.actions'),
    defaultVisible: true,
    defaultWidth: 130,
    pin: 'end',
    className: NO_WRAP,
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
]

const columnsCtl = useTableColumns<UserListItem>('users', columnDefs, (e) =>
  message.error(t('preferences.saveFailed', { error: describe(e) })),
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
  <page-header :title="t('users.localAccounts')">
    <n-button
      v-if="canCreate"
      type="primary"
      @click="openCreate"
    >
      {{ t('users.create') }}
    </n-button>
  </page-header>
  <n-card>
    <n-form
      id="user-filters"
      inline
      :show-feedback="false"
      :show-label="false"
      class="filters"
      @submit.prevent="search"
    >
      <n-form-item>
        <n-input
          v-model:value="filters.q"
          :placeholder="t('users.searchPlaceholder')"
          clearable
          class="search"
        />
      </n-form-item>
      <n-form-item v-if="tenantOptions.length > 1">
        <n-select
          v-model:value="filters.tenant"
          :options="tenantOptions"
          :placeholder="t('users.allTenants')"
          clearable
          class="select"
        />
      </n-form-item>
      <n-form-item>
        <n-select
          v-model:value="filters.status"
          :options="statusOptions"
          :placeholder="t('users.allStatus')"
          clearable
          class="select"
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
    <!-- Search / clear sit with 欄位 above the table (owner's request 2026-12-13). -->
    <div
      class="crx-table-tools"
      data-testid="table-tools"
    >
      <n-button
        type="primary"
        attr-type="submit"
        form="user-filters"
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
      :data="users"
      :loading="loading"
      :row-key="(row: UserListItem) => row.id"
      :pagination="pagination"
      :scroll-x="columnsCtl.scrollX.value"
      table-layout="fixed"
      :data-table-key="columnsCtl.tableKey"
    />
  </n-card>

  <user-create-dialog
    v-model:show="showCreate"
    :source="copySource"
    @created="load"
  />
</template>

<style scoped>
/* No reserved error line under each filter: rows sit a space-3 apart. */
.filters {
  flex-wrap: wrap;
  row-gap: var(--space-3);
  margin-bottom: var(--space-4);
}

.search {
  width: min(280px, calc(100vw - 64px));
}

.select {
  width: 200px;
}

.gap {
  margin-bottom: var(--space-3);
}
</style>
