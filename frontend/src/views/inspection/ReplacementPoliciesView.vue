<script setup lang="ts">
/**
 * Replacement policies (M3 WP-6b on the WP-5 API): "intermediate A replaces intermediate B".
 * Everyone with `inspect.read` sees the platform policies and their own tenant's; changes need
 * `policy.manage` (platform policies: system administrators only). Inspections apply the
 * enabled ones and report "done / not done" without changing the verdict (M3-Q23).
 */
import { NAlert, NButton, NCard, NDataTable, NSpace, NText, useMessage } from 'naive-ui'
import { computed, h, onMounted, ref } from 'vue'
import { useI18n } from 'vue-i18n'

import { replacementPoliciesApi, type ReplacementPolicy } from '@/api/replacementPolicies'
import { tenantsApi, type Tenant } from '@/api/tenants'
import PolicyDialog from '@/components/inspection/PolicyDialog.vue'
import PageHeader from '@/components/PageHeader.vue'
import StatusBadge from '@/components/StatusBadge.vue'
import TableColumnSettings from '@/components/table-columns/TableColumnSettings.vue'
import {
  useTableColumns,
  type TableColumnDef,
} from '@/components/table-columns/useTableColumns'
import { tableButton } from '@/components/tableButton'
import { commonName } from '@/composables/inspections'
import { useApiError } from '@/composables/useApiError'
import { useConfirmDialog } from '@/composables/useConfirmDialog'
import { useLabels } from '@/composables/useLabels'
import { useAuthStore } from '@/stores/auth'

const { t } = useI18n()
const auth = useAuthStore()
const message = useMessage()
const confirm = useConfirmDialog()
const describe = useApiError()
const labels = useLabels()

const policies = ref<ReplacementPolicy[]>([])
const tenants = ref<Tenant[]>([])
const loading = ref(false)
const error = ref<string | null>(null)
const showDialog = ref(false)
const editing = ref<ReplacementPolicy | null>(null)

const platform = computed(() => auth.isPlatform('policy.manage'))
const manageableTenants = computed(() =>
  tenants.value.filter((x) => auth.can('policy.manage', { tenantId: x.id })),
)
const canCreate = computed(() => platform.value || manageableTenants.value.length > 0)
const tenantName = computed(() => new Map(tenants.value.map((x) => [x.id, x.name])))

function canManage(policy: ReplacementPolicy): boolean {
  return policy.tenant_id === null
    ? platform.value
    : auth.can('policy.manage', { tenantId: policy.tenant_id })
}

function level(policy: ReplacementPolicy): string {
  if (policy.tenant_id === null) return t('replacementPolicies.platform')
  return tenantName.value.get(policy.tenant_id) ?? policy.tenant_id
}

async function load(): Promise<void> {
  loading.value = true
  error.value = null
  try {
    policies.value = await replacementPoliciesApi.list()
  } catch (e) {
    error.value = describe(e)
  } finally {
    loading.value = false
  }
}

function openCreate(): void {
  editing.value = null
  showDialog.value = true
}

function openEdit(policy: ReplacementPolicy): void {
  editing.value = policy
  showDialog.value = true
}

async function onSaved(): Promise<void> {
  message.success(t('common.saved'))
  await load()
}

function remove(policy: ReplacementPolicy): void {
  confirm({
    title: t('replacementPolicies.deleteTitle'),
    content: t('replacementPolicies.deleteConfirm', { name: policy.name }),
    positiveText: t('common.delete'),
    negativeText: t('common.cancel'),
    danger: true,
    onPositiveClick: async () => {
      try {
        await replacementPoliciesApi.remove(policy.id)
        message.success(t('common.deleted'))
        await load()
      } catch (e) {
        message.error(describe(e))
      }
    },
  })
}

const columns = (): TableColumnDef<ReplacementPolicy>[] => [
  {
    key: 'name',
    title: t('replacementPolicies.name'),
    pin: 'start',
    defaultVisible: true,
    defaultWidth: 220,
    ellipsis: true,
    render: (row) => row.name,
  },
  {
    key: 'level',
    title: t('replacementPolicies.level'),
    defaultVisible: true,
    defaultWidth: 140,
    render: (row) => level(row),
  },
  {
    key: 'enabled',
    title: t('replacementPolicies.enabled'),
    defaultVisible: true,
    defaultWidth: 100,
    render: (row) =>
      h(StatusBadge, {
        status: row.enabled ? 'valid' : 'unknown',
        label: row.enabled ? t('replacementPolicies.on') : t('replacementPolicies.off'),
      }),
  },
  {
    key: 'new_intermediates',
    title: t('replacementPolicies.fields.new_intermediates'),
    defaultVisible: true,
    defaultWidth: 260,
    ellipsis: true,
    render: (row) =>
      row.new_intermediates.map((c) => commonName(c.subject)).join(t('common.listSeparator')),
  },
  {
    key: 'old_intermediates',
    title: t('replacementPolicies.fields.old_intermediates'),
    defaultVisible: false,
    defaultWidth: 260,
    ellipsis: true,
    render: (row) =>
      row.old_intermediates.map((c) => commonName(c.subject)).join(t('common.listSeparator')) ||
      t('common.none'),
  },
  {
    key: 'expected_chain',
    title: t('replacementPolicies.fields.expected_chain'),
    defaultVisible: false,
    defaultWidth: 120,
    render: (row) =>
      row.expected_chain ? t('replacementPolicies.chainCount', { n: row.expected_chain.length }) : t('common.none'),
  },
  {
    key: 'issued_after',
    title: t('replacementPolicies.issuedAfter'),
    defaultVisible: true,
    defaultWidth: 180,
    render: (row) => (row.issued_after ? labels.dateTime(row.issued_after) : t('common.none')),
  },
  {
    key: 'updated_at',
    title: t('replacementPolicies.updatedAt'),
    defaultVisible: true,
    defaultWidth: 180,
    render: (row) => labels.dateTime(row.updated_at),
  },
  {
    key: 'actions',
    title: t('common.actions'),
    pin: 'end',
    defaultVisible: true,
    defaultWidth: 150,
    render: (row) =>
      canManage(row)
        ? h(NSpace, { size: 4, wrap: false }, () => [
            tableButton(t('common.edit'), () => openEdit(row), {
              ariaLabel: t('replacementPolicies.editLabel', { name: row.name }),
            }),
            tableButton(t('common.delete'), () => remove(row), {
              danger: true,
              ariaLabel: t('replacementPolicies.deleteLabel', { name: row.name }),
            }),
          ])
        : null,
  },
]

const columnsCtl = useTableColumns<ReplacementPolicy>('replacement_policies', columns, (e) =>
  message.error(t('preferences.saveFailed', { error: describe(e) })),
)

onMounted(async () => {
  try {
    tenants.value = await tenantsApi.list()
  } catch {
    // Without a readable tenant list the level column shows ids; the list works.
  }
  await load()
})
</script>

<template>
  <page-header :title="t('replacementPolicies.title')">
    <n-button
      v-if="canCreate"
      type="primary"
      @click="openCreate"
    >
      {{ t('replacementPolicies.create') }}
    </n-button>
  </page-header>
  <n-card>
    <n-text
      depth="3"
      class="crx-help intro"
    >
      {{ t('replacementPolicies.listIntro') }}
    </n-text>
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
      :data="policies"
      :loading="loading"
      :row-key="(row: ReplacementPolicy) => row.id"
      :scroll-x="columnsCtl.scrollX.value"
      table-layout="fixed"
      :data-table-key="columnsCtl.tableKey"
    >
      <template #empty>
        {{ t('replacementPolicies.empty') }}
      </template>
    </n-data-table>
    <policy-dialog
      v-model:show="showDialog"
      :policy="editing"
      :tenants="manageableTenants"
      :platform="platform"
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
</style>
