<script setup lang="ts">
/**
 * Users › External account sources: SAML / OIDC sources of every level the caller manages
 * (system level for platform scope, own customers otherwise), filterable by level. The filter
 * lives in the URL, so the breadcrumb of a source page brings it back.
 */
import {
  NAlert,
  NButton,
  NCard,
  NDataTable,
  NForm,
  NFormItem,
  NInput,
  NModal,
  NSelect,
  NSpace,
  NTag,
  useMessage,
  type SelectOption,
} from 'naive-ui'
import { computed, h, onMounted, ref } from 'vue'
import { useI18n } from 'vue-i18n'
import { useRouter } from 'vue-router'

import type { IdpType } from '@/api/auth'
import {
  IDP_TYPES,
  identityProvidersApi,
  type IdentityProvider,
} from '@/api/identityProviders'
import { tenantsApi, type Tenant } from '@/api/tenants'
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
import { useApiError } from '@/composables/useApiError'
import { useConfirmDialog } from '@/composables/useConfirmDialog'
import { useLabels } from '@/composables/useLabels'
import { useListQuery } from '@/composables/useListQuery'
import { useAuthStore } from '@/stores/auth'

const SYSTEM = '__system__'

const { t } = useI18n()
const router = useRouter()
const confirm = useConfirmDialog()
const message = useMessage()
const auth = useAuthStore()
const describe = useApiError()
const labels = useLabels()

const sources = ref<IdentityProvider[]>([])
const tenants = ref<Tenant[]>([])
const loading = ref(false)
const error = ref<string | null>(null)

const isPlatform = computed(() => auth.isPlatform('idp.manage'))
const manageableTenants = computed(() =>
  tenants.value.filter((x) => auth.can('idp.manage', { tenantId: x.id })),
)

// --- filter (in the URL query) ---------------------------------------------------------

const list = useListQuery<{ level: string | null }>({ level: null })
const filters = list.filters

const levelOptions = computed<SelectOption[]>(() => [
  ...(isPlatform.value ? [{ label: t('idp.systemLevel'), value: SYSTEM }] : []),
  ...manageableTenants.value.map((x) => ({ label: x.name, value: x.id })),
])

async function load(): Promise<void> {
  loading.value = true
  error.value = null
  const level = filters.value.level
  try {
    sources.value = await identityProvidersApi.list(
      level === SYSTEM ? { level: 'system' } : { tenant_id: level },
    )
  } catch (e) {
    error.value = describe(e)
  } finally {
    loading.value = false
  }
}

function applyFilter(): void {
  list.page.value = 1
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

const NO_WRAP = 'crx-nowrap'

/** Empty cell: a muted dash, never blank (table style rule). */
function none() {
  return h('span', { class: 'crx-muted' }, t('common.none'))
}

function levelText(row: IdentityProvider): string {
  return row.tenant_id === null ? t('idp.systemLevel') : (row.tenant_name ?? row.tenant_id)
}

function statusCell(row: IdentityProvider) {
  if (row.enabled) return h(StatusBadge, { status: 'valid', label: t('idp.enabled') })
  if (!row.configured) return h(StatusBadge, { status: 'soon', label: t('idp.notConfigured') })
  return h(StatusBadge, { status: 'unknown', label: t('idp.disabled') })
}

const columnDefs = (): TableColumnDef<IdentityProvider>[] => [
  {
    key: 'name',
    title: t('idp.name'),
    defaultVisible: true,
    defaultWidth: 180,
    pin: 'start',
    ellipsis: true,
    render: (row) =>
      tableLink({ name: 'user-source-detail', params: { idpId: row.id } }, row.name),
  },
  {
    key: 'type',
    title: t('idp.type'),
    defaultVisible: true,
    defaultWidth: 100,
    className: NO_WRAP,
    render: (row) => h(NTag, { size: 'small' }, () => t(`idp.types.${row.type}`)),
  },
  {
    key: 'level',
    title: t('idp.level'),
    defaultVisible: true,
    defaultWidth: 150,
    ellipsis: true,
    render: levelText,
  },
  {
    key: 'status',
    title: t('idp.status'),
    defaultVisible: true,
    defaultWidth: 120,
    className: NO_WRAP,
    render: statusCell,
  },
  {
    key: 'domains',
    title: t('idp.domains'),
    defaultVisible: true,
    defaultWidth: 200,
    ellipsis: true,
    render: (row) =>
      row.domains.length ? row.domains.join(t('common.listSeparator')) : none(),
  },
  {
    key: 'auto_create',
    title: t('idp.autoCreate'),
    defaultVisible: false,
    defaultWidth: 160,
    className: NO_WRAP,
    render: (row) => (row.auto_create ? t('common.yes') : t('common.no')),
  },
  {
    key: 'require_totp',
    title: t('idp.requireTotp'),
    defaultVisible: true,
    defaultWidth: 180,
    className: NO_WRAP,
    render: (row) => (row.require_totp ? t('common.yes') : t('common.no')),
  },
  {
    key: 'cert_not_after',
    title: t('idp.certExpiry'),
    defaultVisible: true,
    defaultWidth: 170,
    ellipsis: true,
    render: (row) => (row.cert_not_after ? labels.dateTime(row.cert_not_after) : none()),
  },
  {
    key: 'updated_at',
    title: t('idp.updatedAt'),
    defaultVisible: false,
    defaultWidth: 170,
    ellipsis: true,
    render: (row) => labels.dateTime(row.updated_at),
  },
  {
    key: 'actions',
    title: t('common.actions'),
    defaultVisible: true,
    defaultWidth: 130,
    pin: 'end',
    className: NO_WRAP,
    render: (row) =>
      h(NSpace, { size: 4, wrap: false }, () => [
        row.enabled
          ? tableButton(t('idp.disable'), () => toggle(row), {
              ariaLabel: t('idp.disableLabel', { name: row.name }),
            })
          : row.configured
            ? tableButton(t('idp.enable'), () => toggle(row), {
                ariaLabel: t('idp.enableLabel', { name: row.name }),
              })
            : null,
        tableButton(t('common.delete'), () => remove(row), {
          danger: true,
          ariaLabel: t('idp.deleteLabel', { name: row.name }),
        }),
      ]),
  },
]

const columnsCtl = useTableColumns<IdentityProvider>('identity_providers', columnDefs, (e) =>
  message.error(t('preferences.saveFailed', { error: describe(e) })),
)

async function setEnabled(row: IdentityProvider, enabled: boolean): Promise<void> {
  try {
    await identityProvidersApi.update(row.id, { enabled })
    message.success(enabled ? t('idp.enableDone') : t('idp.disableDone'))
    await load()
  } catch (e) {
    message.error(describe(e))
  }
}

function toggle(row: IdentityProvider): void {
  if (!row.enabled) {
    void setEnabled(row, true)
    return
  }
  confirm({
    title: t('idp.disable'),
    content: t('idp.disableConfirm', { name: row.name }),
    positiveText: t('idp.disable'),
    negativeText: t('common.cancel'),
    onPositiveClick: () => setEnabled(row, false),
  })
}

function remove(row: IdentityProvider): void {
  confirm({
    danger: true,
    title: t('idp.deleteTitle'),
    content: t('idp.deleteConfirm', { name: row.name }),
    positiveText: t('common.delete'),
    negativeText: t('common.cancel'),
    onPositiveClick: async () => {
      try {
        await identityProvidersApi.remove(row.id)
        message.success(t('idp.deleted'))
        await load()
      } catch (e) {
        message.error(describe(e))
      }
    },
  })
}

// --- create ----------------------------------------------------------------------------

const showCreate = ref(false)
const createType = ref<IdpType>('saml')
const createLevel = ref<string | null>(null)
const createName = ref('')
const createError = ref<string | null>(null)
const creating = ref(false)

const typeOptions = computed<SelectOption[]>(() =>
  IDP_TYPES.map((kind) => ({ label: t(`idp.types.${kind}`), value: kind })),
)
const canCreate = computed(() => levelOptions.value.length > 0)

function openCreate(): void {
  createType.value = 'saml'
  createLevel.value = (levelOptions.value[0]?.value as string | undefined) ?? null
  createName.value = ''
  createError.value = null
  showCreate.value = true
}

async function submitCreate(): Promise<void> {
  if (!createName.value.trim() || createLevel.value === null) return
  creating.value = true
  createError.value = null
  try {
    const created = await identityProvidersApi.create({
      type: createType.value,
      name: createName.value.trim(),
      tenant_id: createLevel.value === SYSTEM ? null : createLevel.value,
    })
    showCreate.value = false
    message.success(t('idp.created'))
    await router.push({ name: 'user-source-detail', params: { idpId: created.id } })
  } catch (e) {
    createError.value = describe(e)
  } finally {
    creating.value = false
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
  <page-header :title="t('idp.title')">
    <n-button
      v-if="canCreate"
      type="primary"
      @click="openCreate"
    >
      {{ t('idp.create') }}
    </n-button>
  </page-header>
  <n-card>
    <n-form
      inline
      :show-feedback="false"
      :show-label="false"
      class="filters"
      @submit.prevent="applyFilter"
    >
      <n-form-item v-if="levelOptions.length > 1">
        <n-select
          v-model:value="filters.level"
          :options="levelOptions"
          :placeholder="t('idp.allLevels')"
          clearable
          class="select"
          @update:value="applyFilter"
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
    <div class="crx-table-tools">
      <table-column-settings :controller="columnsCtl" />
    </div>
    <n-data-table
      size="small"
      :single-line="true"
      :columns="columnsCtl.tableColumns.value"
      :data="sources"
      :loading="loading"
      :row-key="(row: IdentityProvider) => row.id"
      :pagination="pagination"
      :scroll-x="columnsCtl.scrollX.value"
      table-layout="fixed"
      :data-table-key="columnsCtl.tableKey"
    />
  </n-card>

  <n-modal
    v-model:show="showCreate"
    preset="card"
    class="form-modal"
    :title="t('idp.createTitle')"
  >
    <n-form @submit.prevent="submitCreate">
      <n-alert
        v-if="createError"
        type="error"
        :show-icon="false"
        class="gap"
      >
        {{ createError }}
      </n-alert>
      <n-form-item :label="t('idp.type')">
        <n-select
          v-model:value="createType"
          :options="typeOptions"
        />
      </n-form-item>
      <n-form-item :label="t('idp.level')">
        <n-select
          v-model:value="createLevel"
          :options="levelOptions"
        />
      </n-form-item>
      <n-form-item :label="t('idp.name')">
        <n-input
          v-model:value="createName"
          :maxlength="200"
        />
      </n-form-item>
      <n-space justify="end">
        <action-button @click="showCreate = false">
          {{ t('common.cancel') }}
        </action-button>
        <n-button
          type="primary"
          attr-type="submit"
          :loading="creating"
          :disabled="!createName.trim() || createLevel === null"
        >
          {{ t('common.create') }}
        </n-button>
      </n-space>
    </n-form>
  </n-modal>
</template>

<style scoped>
/* No reserved error line under each filter: rows sit a space-3 apart. */
.filters {
  flex-wrap: wrap;
  row-gap: var(--space-3);
  margin-bottom: var(--space-4);
}

.select {
  width: 220px;
}

.gap {
  margin-bottom: var(--space-3);
}
</style>
