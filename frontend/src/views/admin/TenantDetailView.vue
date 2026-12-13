<script setup lang="ts">
import {
  NAlert,
  NButton,
  NCard,
  NDataTable,
  NDescriptions,
  NDescriptionsItem,
  NForm,
  NFormItem,
  NInput,
  NInputNumber,
  NModal,
  NSelect,
  NSpace,
  useMessage,
} from 'naive-ui'
import { computed, h, onMounted, ref } from 'vue'
import { useI18n } from 'vue-i18n'
import { useRouter } from 'vue-router'

import {
  SITE_KINDS,
  sitesApi,
  tenantsApi,
  type Site,
  type SiteInput,
  type Tenant,
  type TenantInput,
} from '@/api/tenants'
import ActionButton from '@/components/ActionButton.vue'
import CardHeader from '@/components/CardHeader.vue'
import TableColumnSettings from '@/components/table-columns/TableColumnSettings.vue'
import {
  useTableColumns,
  type TableColumnDef,
} from '@/components/table-columns/useTableColumns'
import { tableButton } from '@/components/tableButton'
import { useApiError } from '@/composables/useApiError'
import { useConfirmDialog } from '@/composables/useConfirmDialog'
import { useLabels } from '@/composables/useLabels'
import { useAuthStore } from '@/stores/auth'
import { useBreadcrumbLabel } from '@/stores/breadcrumbs'

const props = defineProps<{ id: string }>()

const { t } = useI18n()
const router = useRouter()
const confirm = useConfirmDialog()
const message = useMessage()
const auth = useAuthStore()
const describe = useApiError()
const labels = useLabels()

const tenant = ref<Tenant | null>(null)
const sites = ref<Site[]>([])
const error = ref<string | null>(null)
const loading = ref(false)

useBreadcrumbLabel(() => tenant.value?.name)

const scope = computed(() => ({ tenantId: props.id }))
const canEditTenant = computed(() => auth.can('tenant.update', scope.value))
/** The platform default idle logout, used when the customer has no value of its own. */
const platformIdle = computed(() => auth.me?.session_idle_platform_minutes ?? 30)
const idleText = computed(() => {
  const own = tenant.value?.session_idle_minutes
  return own == null
    ? t('tenants.sessionIdlePlatform', { minutes: platformIdle.value })
    : t('tenants.sessionIdleMinutes', { minutes: own })
})
const canDeleteTenant = computed(() => auth.can('tenant.delete', 'platform'))
const canCreateSite = computed(() => auth.can('site.create', scope.value))
const canDeleteSite = computed(() => auth.can('site.delete', scope.value))
const canEditSite = (site: Site) => auth.can('site.update', { tenantId: site.tenant_id, siteId: site.id })

async function load(): Promise<void> {
  loading.value = true
  error.value = null
  try {
    const [found, list] = await Promise.all([tenantsApi.get(props.id), sitesApi.list(props.id)])
    tenant.value = found
    sites.value = list
  } catch (e) {
    error.value = describe(e)
  } finally {
    loading.value = false
  }
}

// --- tenant ----------------------------------------------------------------------------

const showTenantForm = ref(false)
const tenantForm = ref<TenantInput>({
  name: '',
  contact: null,
  expiry_threshold_days: 30,
  expiry_urgent_days: 7,
  session_idle_minutes: null,
})
const tenantFormError = ref<string | null>(null)
const saving = ref(false)

function editTenant(): void {
  if (!tenant.value) return
  const { name, contact, expiry_threshold_days, expiry_urgent_days, session_idle_minutes } =
    tenant.value
  tenantForm.value = {
    name,
    contact,
    expiry_threshold_days,
    expiry_urgent_days,
    session_idle_minutes,
  }
  tenantFormError.value = null
  showTenantForm.value = true
}

async function saveTenant(): Promise<void> {
  saving.value = true
  tenantFormError.value = null
  try {
    tenant.value = await tenantsApi.update(props.id, {
      name: tenantForm.value.name.trim(),
      contact: tenantForm.value.contact?.trim() || null,
      expiry_threshold_days: tenantForm.value.expiry_threshold_days,
      expiry_urgent_days: tenantForm.value.expiry_urgent_days,
      // Always sent: an empty field (null) means "follow the platform default".
      session_idle_minutes: tenantForm.value.session_idle_minutes ?? null,
    })
    showTenantForm.value = false
    message.success(t('common.saved'))
    // The idle warning follows the limit now in force for the signed-in account.
    if (auth.me?.tenant_id === props.id) await auth.refresh()
  } catch (e) {
    tenantFormError.value = describe(e)
  } finally {
    saving.value = false
  }
}

function deleteTenant(): void {
  if (!tenant.value) return
  confirm({
    danger: true,
    title: t('tenants.deleteTitle'),
    content: t('tenants.deleteConfirm', { name: tenant.value.name }),
    positiveText: t('common.delete'),
    negativeText: t('common.cancel'),
    onPositiveClick: async () => {
      try {
        await tenantsApi.remove(props.id)
        message.success(t('common.deleted'))
        await router.replace({ name: 'tenants' })
      } catch (e) {
        message.error(describe(e))
      }
    },
  })
}

// --- sites -----------------------------------------------------------------------------

const showSiteForm = ref(false)
const editingSite = ref<Site | null>(null)
const siteForm = ref<SiteInput>({ name: '', kind: 'datacenter', description: null })
const siteFormError = ref<string | null>(null)
const kindOptions = computed(() => SITE_KINDS.map((k) => ({ label: labels.siteKind(k), value: k })))

function openSite(site: Site | null): void {
  editingSite.value = site
  siteForm.value = site
    ? { name: site.name, kind: site.kind, description: site.description }
    : { name: '', kind: 'datacenter', description: null }
  siteFormError.value = null
  showSiteForm.value = true
}

async function saveSite(): Promise<void> {
  saving.value = true
  siteFormError.value = null
  const body: SiteInput = {
    name: siteForm.value.name.trim(),
    kind: siteForm.value.kind,
    description: siteForm.value.description?.trim() || null,
  }
  try {
    if (editingSite.value) {
      await sitesApi.update(editingSite.value.id, body)
    } else {
      await sitesApi.create(props.id, body)
    }
    showSiteForm.value = false
    message.success(t('common.saved'))
    sites.value = await sitesApi.list(props.id)
  } catch (e) {
    siteFormError.value = describe(e)
  } finally {
    saving.value = false
  }
}

function deleteSite(site: Site): void {
  confirm({
    danger: true,
    title: t('sites.deleteTitle'),
    content: t('sites.deleteConfirm', { name: site.name }),
    positiveText: t('common.delete'),
    negativeText: t('common.cancel'),
    onPositiveClick: async () => {
      try {
        await sitesApi.remove(site.id)
        message.success(t('common.deleted'))
        sites.value = sites.value.filter((s) => s.id !== site.id)
      } catch (e) {
        message.error(describe(e))
      }
    },
  })
}

// One line per row (see PasswordPoliciesView); name pinned left, actions right.
const siteColumnDefs = (): TableColumnDef<Site>[] => [
  {
    key: 'name',
    title: t('sites.name'),
    defaultVisible: true,
    defaultWidth: 200,
    pin: 'start',
    ellipsis: true,
    render: (row) => row.name,
  },
  {
    key: 'kind',
    title: t('sites.kind'),
    defaultVisible: true,
    defaultWidth: 110,
    ellipsis: true,
    render: (row) => labels.siteKind(row.kind),
  },
  {
    key: 'description',
    title: t('sites.description'),
    defaultVisible: true,
    defaultWidth: 280,
    ellipsis: true,
    render: (row) => row.description ?? '',
  },
  {
    key: 'actions',
    title: t('common.actions'),
    defaultVisible: true,
    defaultWidth: 130,
    pin: 'end',
    className: 'crx-nowrap',
    render: (row) =>
      h(NSpace, { size: 4, wrap: false }, () => [
        canEditSite(row) ? tableButton(t('common.edit'), () => openSite(row)) : null,
        canDeleteSite.value
          ? tableButton(t('common.delete'), () => deleteSite(row), { danger: true })
          : null,
      ]),
  },
]

const siteColumnsCtl = useTableColumns<Site>('tenant_sites', siteColumnDefs, (e) =>
  message.error(t('preferences.saveFailed', { error: describe(e) })),
)

onMounted(load)
</script>

<template>
  <div class="stack">
    <n-alert
      v-if="error"
      key="error"
      type="error"
      :show-icon="false"
    >
      {{ error }}
    </n-alert>

    <n-card
      v-if="tenant"
      key="tenant"
    >
      <template #header>
        <card-header :title="tenant.name">
          <action-button
            v-if="canEditTenant"
            @click="editTenant"
          >
            {{ t('common.edit') }}
          </action-button>
          <action-button
            v-if="canDeleteTenant"
            danger
            @click="deleteTenant"
          >
            {{ t('common.delete') }}
          </action-button>
        </card-header>
      </template>
      <n-descriptions
        :column="1"
        label-placement="left"
      >
        <n-descriptions-item :label="t('tenants.contact')">
          <span class="pre">{{ tenant.contact || t('common.none') }}</span>
        </n-descriptions-item>
        <n-descriptions-item :label="t('tenants.expiryDays')">
          {{ tenant.expiry_threshold_days }}
        </n-descriptions-item>
        <n-descriptions-item :label="t('tenants.urgentDays')">
          {{ tenant.expiry_urgent_days }}
        </n-descriptions-item>
        <n-descriptions-item :label="t('tenants.sessionIdle')">
          {{ idleText }}
        </n-descriptions-item>
        <n-descriptions-item :label="t('common.createdAt')">
          {{ labels.dateTime(tenant.created_at) }}
        </n-descriptions-item>
      </n-descriptions>
    </n-card>

    <n-card
      v-if="tenant"
      key="sites"
    >
      <template #header>
        <card-header :title="t('tenants.sites')">
          <n-button
            v-if="canCreateSite"
            type="primary"
            @click="openSite(null)"
          >
            {{ t('sites.create') }}
          </n-button>
        </card-header>
      </template>
      <div class="crx-table-tools">
        <table-column-settings :controller="siteColumnsCtl" />
      </div>
      <n-data-table
        size="small"
        :single-line="true"
        :columns="siteColumnsCtl.tableColumns.value"
        :data="sites"
        :loading="loading"
        :row-key="(row: Site) => row.id"
        :scroll-x="siteColumnsCtl.scrollX.value"
        table-layout="fixed"
        :data-table-key="siteColumnsCtl.tableKey"
      >
        <template #empty>
          {{ t('sites.empty') }}
        </template>
      </n-data-table>
    </n-card>
  </div>

  <n-modal
    v-model:show="showTenantForm"
    preset="card"
    :title="t('tenants.edit')"
    class="form-modal"
  >
    <n-form @submit.prevent="saveTenant">
      <n-alert
        v-if="tenantFormError"
        type="error"
        :show-icon="false"
        class="gap"
      >
        {{ tenantFormError }}
      </n-alert>
      <n-form-item :label="t('tenants.name')">
        <n-input
          v-model:value="tenantForm.name"
          :maxlength="200"
        />
      </n-form-item>
      <n-form-item :label="t('tenants.contact')">
        <n-input
          v-model:value="tenantForm.contact"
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
          v-model:value="tenantForm.expiry_threshold_days"
          :min="1"
          :max="365"
        />
      </n-form-item>
      <n-form-item
        :label="t('tenants.urgentDays')"
        :feedback="t('tenants.urgentDaysHint')"
      >
        <n-input-number
          v-model:value="tenantForm.expiry_urgent_days"
          :min="1"
          :max="tenantForm.expiry_threshold_days || 365"
        />
      </n-form-item>
      <n-form-item
        :label="t('tenants.sessionIdle')"
        :feedback="t('tenants.sessionIdleHint', { minutes: platformIdle })"
      >
        <n-input-number
          v-model:value="tenantForm.session_idle_minutes"
          :min="1"
          :max="480"
          clearable
          :placeholder="t('tenants.sessionIdlePlatform', { minutes: platformIdle })"
        />
      </n-form-item>
      <n-space justify="end">
        <action-button @click="showTenantForm = false">
          {{ t('common.cancel') }}
        </action-button>
        <n-button
          type="primary"
          attr-type="submit"
          :loading="saving"
          :disabled="!tenantForm.name.trim()"
        >
          {{ t('common.save') }}
        </n-button>
      </n-space>
    </n-form>
  </n-modal>

  <n-modal
    v-model:show="showSiteForm"
    preset="card"
    :title="editingSite ? t('sites.edit') : t('sites.create')"
    class="form-modal"
  >
    <n-form @submit.prevent="saveSite">
      <n-alert
        v-if="siteFormError"
        type="error"
        :show-icon="false"
        class="gap"
      >
        {{ siteFormError }}
      </n-alert>
      <n-form-item :label="t('sites.name')">
        <n-input
          v-model:value="siteForm.name"
          :maxlength="200"
        />
      </n-form-item>
      <n-form-item :label="t('sites.kind')">
        <n-select
          v-model:value="siteForm.kind"
          :options="kindOptions"
        />
      </n-form-item>
      <n-form-item :label="t('sites.description')">
        <n-input
          v-model:value="siteForm.description"
          type="textarea"
          :maxlength="2000"
          :autosize="{ minRows: 2 }"
        />
      </n-form-item>
      <n-space justify="end">
        <action-button @click="showSiteForm = false">
          {{ t('common.cancel') }}
        </action-button>
        <n-button
          type="primary"
          attr-type="submit"
          :loading="saving"
          :disabled="!siteForm.name.trim()"
        >
          {{ editingSite ? t('common.save') : t('common.create') }}
        </n-button>
      </n-space>
    </n-form>
  </n-modal>
</template>

<style scoped>
.stack {
  display: flex;
  flex-direction: column;
  gap: var(--space-4);
}

.gap {
  margin-bottom: var(--space-3);
}

.pre {
  white-space: pre-wrap;
}
</style>
