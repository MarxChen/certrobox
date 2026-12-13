<script setup lang="ts">
import {
  NAlert,
  NButton,
  NCard,
  NCheckbox,
  NDataTable,
  NDrawer,
  NDrawerContent,
  NForm,
  NFormItem,
  NInput,
  NInputNumber,
  NSelect,
  NSpace,
  NSwitch,
  NTag,
  NText,
  useMessage,
  type SelectOption,
} from 'naive-ui'
import { computed, h, onMounted, ref } from 'vue'
import { useI18n } from 'vue-i18n'

import {
  DEFAULT_RULES,
  DESCRIPTION_MAX,
  NAME_MAX,
  RULE_BOUNDS,
  RULE_KEYS,
  passwordPoliciesApi,
  type NumberRule,
  type PasswordPolicy,
  type PasswordPolicyInput,
  type PasswordRules,
  type SwitchRule,
} from '@/api/passwordPolicies'
import { tenantsApi, type Tenant } from '@/api/tenants'
import ActionButton from '@/components/ActionButton.vue'
import PageHeader from '@/components/PageHeader.vue'
import StatusBadge from '@/components/StatusBadge.vue'
import TableColumnSettings from '@/components/table-columns/TableColumnSettings.vue'
import {
  useTableColumns,
  type TableColumnDef,
} from '@/components/table-columns/useTableColumns'
import { tableAction } from '@/components/TableLink'
import { tableButton } from '@/components/tableButton'
import { useApiError } from '@/composables/useApiError'
import { useConfirmDialog } from '@/composables/useConfirmDialog'
import { useAuthStore } from '@/stores/auth'

const SYSTEM = '__system__'

const { t } = useI18n()
const confirm = useConfirmDialog()
const message = useMessage()
const auth = useAuthStore()
const describe = useApiError()

const policies = ref<PasswordPolicy[]>([])
const tenants = ref<Tenant[]>([])
const loading = ref(false)
const error = ref<string | null>(null)
const tenantFilter = ref<string | null>(null)

const isPlatform = computed(() => auth.isPlatform('password_policy.manage'))
const tenantName = computed(() => new Map(tenants.value.map((x) => [x.id, x.name])))
const systemDefault = computed(() => policies.value.find((p) => p.is_default && !p.tenant_id))

function canEdit(policy: PasswordPolicy): boolean {
  return auth.can('password_policy.manage', { tenantId: policy.tenant_id })
}

function levelText(policy: PasswordPolicy): string {
  if (policy.tenant_id === null) return t('policies.systemLevel')
  return tenantName.value.get(policy.tenant_id) ?? policy.tenant_id
}

async function load(): Promise<void> {
  loading.value = true
  error.value = null
  try {
    const filter = tenantFilter.value === SYSTEM ? null : tenantFilter.value
    const rows = await passwordPoliciesApi.list(filter)
    policies.value =
      tenantFilter.value === SYSTEM ? rows.filter((p) => p.tenant_id === null) : rows
  } catch (e) {
    error.value = describe(e)
  } finally {
    loading.value = false
  }
}

const filterOptions = computed<SelectOption[]>(() => [
  { label: t('policies.systemLevel'), value: SYSTEM },
  ...tenants.value.map((x) => ({ label: x.name, value: x.id })),
])

// --- table -----------------------------------------------------------------------------

function summary(p: PasswordPolicy): string {
  const parts = [t('policies.summary.length', { n: p.min_length })]
  const classes = [
    [p.min_upper, 'upper'],
    [p.min_lower, 'lower'],
    [p.min_digit, 'digit'],
    [p.min_symbol, 'symbol'],
  ] as const
  for (const [n, key] of classes) if (n > 0) parts.push(t(`policies.summary.${key}`, { n }))
  return parts.join(t('common.listSeparator'))
}

/** The default of a level can be changed by whoever may edit that level's rules. */
function defaultCell(row: PasswordPolicy): ReturnType<typeof h> | null {
  if (row.is_default) {
    const tag = h(NTag, { size: 'small', type: 'success', bordered: false }, () =>
      t('policies.default'),
    )
    // A tenant default can be dropped (back to the system default); the system default only
    // replaced.
    if (row.tenant_id === null || !canEdit(row)) return tag
    return h(NSpace, { size: 4, align: 'center', wrap: false }, () => [
      tag,
      tableButton(t('policies.unsetDefault'), () => void setDefault(row, false), {
        ariaLabel: t('policies.unsetDefaultLabel', { name: row.name }),
      }),
    ])
  }
  if (!canEdit(row)) return null
  return tableButton(t('policies.setDefault'), () => void setDefault(row, true), {
    ariaLabel: t('policies.setDefaultLabel', { name: row.name }),
  })
}

/** Muted "—" for an empty cell. */
function none(): ReturnType<typeof h> {
  return h('span', { class: 'crx-muted' }, t('common.none'))
}

/**
 * One line per row: text columns truncate with the full text in a tooltip, the others never
 * wrap. Widths fit the usual content (e.g. "predefined-pwd-rule", "5 次錯誤鎖 15 分鐘") with the
 * header; the table scrolls sideways when the window is narrower than their sum. The name is
 * pinned left and the actions right (column settings, M1d component).
 */
const NO_WRAP = 'crx-nowrap'

/** A column shown by default (every column of this list is). */
function col(
  key: string,
  title: string,
  width: number,
  extra: Partial<TableColumnDef<PasswordPolicy>>,
): TableColumnDef<PasswordPolicy> {
  return { key, title, defaultVisible: true, defaultWidth: width, ...extra }
}

const columnDefs = (): TableColumnDef<PasswordPolicy>[] => [
  col('name', t('policies.name'), 190, {
    pin: 'start',
    ellipsis: true,
    render: (row) => tableAction(row.name, () => openEdit(row)),
  }),
  col('description', t('policies.description'), 200, {
    ellipsis: true,
    render: (row) => (row.description ? h('span', { class: 'crx-muted' }, row.description) : none()),
  }),
  col('level', t('policies.level'), 120, { ellipsis: true, render: levelText }),
  col('is_default', t('policies.default'), 150, { className: NO_WRAP, render: defaultCell }),
  col('composition', t('policies.composition'), 180, { ellipsis: true, render: summary }),
  col('max_age_days', t('policies.maxAge'), 100, {
    ellipsis: true,
    render: (row) =>
      row.max_age_days ? t('policies.days', { n: row.max_age_days }) : t('policies.noExpiry'),
  }),
  col('history_count', t('policies.history'), 100, {
    className: 'crx-num crx-nowrap',
    render: (row) => String(row.history_count),
  }),
  col('lockout', t('policies.lockout'), 180, {
    ellipsis: true,
    render: (row) =>
      t('policies.lockoutSummary', { n: row.lockout_max_failures, m: row.lockout_minutes }),
  }),
  col('user_count', t('policies.userCount'), 110, {
    className: 'crx-num crx-nowrap',
    render: (row) => String(row.user_count),
  }),
  col('floor', t('policies.floor'), 160, {
    className: NO_WRAP,
    // Only rules looser than the system default are flagged.
    render: (row) =>
      row.looser_than_system_default.length
        ? h(StatusBadge, { status: 'soon', label: t('policies.looser') })
        : none(),
  }),
  col('actions', t('common.actions'), 130, {
    pin: 'end',
    className: NO_WRAP,
    render: (row) =>
      h(NSpace, { size: 4, wrap: false }, () => [
        levelOptions.value.length
          ? tableButton(t('policies.copy'), () => void copy(row), {
              ariaLabel: t('policies.copyLabel', { name: row.name }),
            })
          : null,
        canEdit(row) && !(row.is_default && row.tenant_id === null)
          ? tableButton(t('common.delete'), () => remove(row), { danger: true })
          : null,
      ]),
  }),
]

const columnsCtl = useTableColumns<PasswordPolicy>('password_policies', columnDefs, (e) =>
  message.error(t('preferences.saveFailed', { error: describe(e) })),
)

async function setDefault(policy: PasswordPolicy, value: boolean): Promise<void> {
  try {
    await passwordPoliciesApi.update(policy.id, { is_default: value })
    message.success(
      value ? t('policies.defaultSet', { name: policy.name }) : t('policies.defaultUnset'),
    )
    await load()
  } catch (e) {
    message.error(describe(e), { duration: 6000 })
  }
}

/** Copy into the caller's own level (the server picks it), then edit the copy. */
async function copy(policy: PasswordPolicy): Promise<void> {
  try {
    const created = await passwordPoliciesApi.copy(policy.id)
    message.success(t('policies.copied', { name: created.name }))
    await load()
    openEdit(created)
  } catch (e) {
    message.error(describe(e), { duration: 6000 })
  }
}

function remove(policy: PasswordPolicy): void {
  confirm({
    danger: true,
    title: t('policies.deleteTitle'),
    content: t('policies.deleteConfirm', { name: policy.name }),
    positiveText: t('common.delete'),
    negativeText: t('common.cancel'),
    onPositiveClick: async () => {
      try {
        await passwordPoliciesApi.remove(policy.id)
        message.success(t('common.deleted'))
        await load()
      } catch (e) {
        message.error(describe(e), { duration: 6000 })
      }
    },
  })
}

// --- form ------------------------------------------------------------------------------

interface Form extends PasswordRules {
  name: string
  description: string
  tenant_id: string | null
  is_default: boolean
  require_password_change: boolean
}

/** Where the caller may create policies. Declared before `form`: blankForm() reads it. */
const levelOptions = computed<SelectOption[]>(() => [
  ...(isPlatform.value ? [{ label: t('policies.systemLevel'), value: SYSTEM }] : []),
  ...tenants.value
    .filter((x) => auth.can('password_policy.manage', { tenantId: x.id }))
    .map((x) => ({ label: x.name, value: x.id })),
])

const show = ref(false)
const editing = ref<PasswordPolicy | null>(null)
const form = ref<Form>(blankForm())
const formError = ref<string | null>(null)
const saving = ref(false)

const readOnly = computed(() => editing.value !== null && !canEdit(editing.value))

function blankForm(): Form {
  // New policies start from the current system default's rules.
  const base: PasswordRules = { ...DEFAULT_RULES }
  const floor = systemDefault.value
  if (floor) for (const key of RULE_KEYS) Object.assign(base, { [key]: floor[key] })
  const firstTenant = levelOptions.value.find((o) => o.value !== SYSTEM)?.value
  return {
    ...base,
    name: '',
    description: '',
    tenant_id: isPlatform.value ? null : typeof firstTenant === 'string' ? firstTenant : null,
    is_default: false,
    require_password_change: false,
  }
}

function openCreate(): void {
  editing.value = null
  form.value = blankForm()
  formError.value = null
  show.value = true
}

function openEdit(policy: PasswordPolicy): void {
  editing.value = policy
  const rules = Object.fromEntries(RULE_KEYS.map((k) => [k, policy[k]])) as unknown as PasswordRules
  form.value = {
    ...rules,
    name: policy.name,
    description: policy.description ?? '',
    tenant_id: policy.tenant_id,
    is_default: policy.is_default,
    require_password_change: false,
  }
  formError.value = null
  show.value = true
}

const levelValue = computed({
  get: () => form.value.tenant_id ?? SYSTEM,
  set: (value: string) => {
    form.value.tenant_id = value === SYSTEM ? null : value
  },
})

async function save(): Promise<void> {
  saving.value = true
  formError.value = null
  const rules = Object.fromEntries(RULE_KEYS.map((k) => [k, form.value[k]])) as unknown as PasswordRules
  try {
    if (editing.value) {
      await passwordPoliciesApi.update(editing.value.id, {
        ...rules,
        name: form.value.name.trim(),
        // "" clears it.
        description: form.value.description.trim(),
        is_default: form.value.is_default,
        require_password_change: form.value.require_password_change,
      })
    } else {
      const body: PasswordPolicyInput = {
        ...rules,
        name: form.value.name.trim(),
        description: form.value.description.trim() || null,
        tenant_id: form.value.tenant_id,
        is_default: form.value.is_default,
      }
      await passwordPoliciesApi.create(body)
    }
    message.success(t('common.saved'))
    show.value = false
    await load()
  } catch (e) {
    formError.value = describe(e)
  } finally {
    saving.value = false
  }
}

const numberFields: { key: NumberRule; hint?: string }[] = [
  { key: 'min_length' },
  { key: 'min_upper' },
  { key: 'min_lower' },
  { key: 'min_digit' },
  { key: 'min_symbol' },
  { key: 'max_age_days', hint: 'maxAgeHint' },
  { key: 'expiry_reminder_days', hint: 'reminderHint' },
  { key: 'history_count', hint: 'historyHint' },
  { key: 'lockout_max_failures' },
  { key: 'lockout_minutes' },
]

function setNumber(key: NumberRule, value: number | null): void {
  form.value[key] = value ?? RULE_BOUNDS[key][0]
}

const switchFields: { key: SwitchRule; hint?: string }[] = [
  { key: 'check_common_passwords' },
  { key: 'check_username' },
  { key: 'require_totp', hint: 'requireTotpHint' },
]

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
  <page-header :title="t('policies.title')">
    <n-button
      v-if="levelOptions.length"
      type="primary"
      @click="openCreate"
    >
      {{ t('policies.create') }}
    </n-button>
  </page-header>
  <n-card>
    <n-space
      vertical
      size="small"
      class="gap"
    >
      <n-text
        depth="3"
        class="crx-help"
      >
        {{ t('policies.intro') }}
      </n-text>
      <n-space align="center">
        <n-select
          v-model:value="tenantFilter"
          :options="filterOptions"
          :placeholder="t('policies.allLevels')"
          clearable
          filterable
          class="filter"
          @update:value="load"
        />
      </n-space>
    </n-space>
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
      :columns="columnsCtl.tableColumns.value"
      :data="policies"
      :loading="loading"
      :row-key="(row: PasswordPolicy) => row.id"
      :scroll-x="columnsCtl.scrollX.value"
      table-layout="fixed"
      size="small"
      :single-line="true"
      :data-table-key="columnsCtl.tableKey"
    />
  </n-card>

  <n-drawer
    v-model:show="show"
    width="min(520px, 100vw)"
    placement="right"
  >
    <n-drawer-content
      :title="editing ? editing.name : t('policies.create')"
      closable
    >
      <n-form
        :disabled="readOnly"
        label-placement="top"
        @submit.prevent="save"
      >
        <n-alert
          v-if="readOnly"
          type="info"
          :show-icon="false"
          class="gap"
        >
          {{ t('policies.readOnly') }}
        </n-alert>
        <n-alert
          v-if="editing?.looser_than_system_default.length"
          type="warning"
          :show-icon="false"
          class="gap"
        >
          {{
            t('policies.looserNotice', {
              fields: editing.looser_than_system_default
                .map((f) => t(`policies.fields.${f}`))
                .join(t('common.listSeparator')),
            })
          }}
        </n-alert>
        <n-alert
          v-if="formError"
          type="error"
          :show-icon="false"
          class="gap"
        >
          {{ formError }}
        </n-alert>
        <n-form-item :label="t('policies.name')">
          <n-input
            v-model:value="form.name"
            :maxlength="NAME_MAX"
          />
        </n-form-item>
        <n-form-item :label="t('policies.description')">
          <n-input
            v-model:value="form.description"
            type="textarea"
            :autosize="{ minRows: 1, maxRows: 4 }"
            :maxlength="DESCRIPTION_MAX"
          />
        </n-form-item>
        <n-form-item
          :label="t('policies.level')"
          :feedback="!isPlatform ? t('policies.floorHint') : undefined"
        >
          <n-select
            v-model:value="levelValue"
            :options="levelOptions"
            :disabled="editing !== null"
          />
        </n-form-item>
        <div class="grid">
          <n-form-item
            v-for="field in numberFields"
            :key="field.key"
            :label="t(`policies.fields.${field.key}`)"
            :feedback="field.hint ? t(`policies.${field.hint}`) : undefined"
          >
            <n-input-number
              :value="form[field.key]"
              :min="RULE_BOUNDS[field.key][0]"
              :max="RULE_BOUNDS[field.key][1]"
              :precision="0"
              @update:value="(v: number | null) => setNumber(field.key, v)"
            />
          </n-form-item>
        </div>
        <n-form-item
          v-for="field in switchFields"
          :key="field.key"
          :show-label="false"
          :feedback="field.hint ? t(`policies.${field.hint}`) : undefined"
          :show-feedback="field.hint !== undefined"
        >
          <n-checkbox v-model:checked="form[field.key]">
            {{ t(`policies.fields.${field.key}`) }}
          </n-checkbox>
        </n-form-item>
        <n-form-item
          :label="t('policies.makeDefault')"
          :feedback="t('policies.makeDefaultHint')"
        >
          <n-switch
            v-model:value="form.is_default"
            :disabled="editing?.is_default === true && editing.tenant_id === null"
          />
        </n-form-item>
        <n-form-item
          v-if="editing"
          :show-label="false"
          :feedback="t('policies.requireChangeHint')"
        >
          <n-checkbox v-model:checked="form.require_password_change">
            {{ t('policies.requireChange') }}
          </n-checkbox>
        </n-form-item>
        <n-text
          depth="3"
          class="crx-help block"
        >
          {{ t('policies.applyNotice') }}
        </n-text>
        <n-space
          v-if="!readOnly"
          justify="end"
        >
          <action-button @click="show = false">
            {{ t('common.cancel') }}
          </action-button>
          <n-button
            type="primary"
            attr-type="submit"
            :loading="saving"
            :disabled="!form.name.trim()"
          >
            {{ t('common.save') }}
          </n-button>
        </n-space>
      </n-form>
    </n-drawer-content>
  </n-drawer>
</template>

<style scoped>
.gap {
  margin-bottom: var(--space-3);
}

.filter {
  width: 240px;
}

.grid {
  display: grid;
  grid-template-columns: repeat(auto-fill, minmax(min(200px, 100%), 1fr));
  column-gap: var(--space-3);
}

.block {
  display: block;
  margin-bottom: var(--space-3);
}
</style>
