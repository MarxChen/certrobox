<script setup lang="ts">
import {
  NAlert,
  NButton,
  NCard,
  NCheckbox,
  NDataTable,
  NDescriptions,
  NDescriptionsItem,
  NForm,
  NFormItem,
  NInput,
  NModal,
  NRadio,
  NRadioGroup,
  NSelect,
  NSpace,
  NTabPane,
  NTabs,
  NTag,
  NText,
  useDialog,
  useMessage,
  type SelectOption,
} from 'naive-ui'
import { computed, onMounted, ref, watch } from 'vue'
import { useI18n } from 'vue-i18n'
import { useRoute, useRouter } from 'vue-router'

import {
  inheritedDefault,
  passwordPoliciesApi,
  type EffectivePasswordPolicy,
  type PasswordPolicy,
  type PolicySource,
} from '@/api/passwordPolicies'
import { sitesApi, tenantsApi, type Site, type Tenant } from '@/api/tenants'
import { usersApi, type RoleAssignment, type User, type UserIdentity } from '@/api/users'
import type { Role } from '@/auth/permissions'
import {
  roleChoicesFor,
  siteAllowed as roleSiteAllowed,
  siteMissing as roleSiteMissing,
} from '@/auth/roleScopes'
import PasswordRequirements from '@/components/PasswordRequirements.vue'
import StatusBadge from '@/components/StatusBadge.vue'
import TableColumnSettings from '@/components/table-columns/TableColumnSettings.vue'
import {
  useTableColumns,
  type TableColumnDef,
} from '@/components/table-columns/useTableColumns'
import TrustedIpEditor from '@/components/TrustedIpEditor.vue'
import UserCreateDialog from '@/components/UserCreateDialog.vue'
import { tableButton } from '@/components/tableButton'
import { useApiError } from '@/composables/useApiError'
import { useLabels } from '@/composables/useLabels'
import type { TrustedIpSource } from '@/composables/useTrustedIpEditor'
import { useAuthStore } from '@/stores/auth'
import { useBreadcrumbLabel } from '@/stores/breadcrumbs'

const props = defineProps<{ id: string }>()

const { t } = useI18n()
const route = useRoute()
const router = useRouter()
const dialog = useDialog()
const message = useMessage()
const auth = useAuthStore()
const describe = useApiError()
const labels = useLabels()

const user = ref<User | null>(null)
const tenant = ref<Tenant | null>(null)
const sites = ref<Site[]>([])
const assignments = ref<RoleAssignment[]>([])
const error = ref<string | null>(null)

useBreadcrumbLabel(() => {
  const u = user.value
  if (!u) return null
  return u.display_name ? `${u.display_name} (${u.username})` : u.username
})

const tab = ref(typeof route.query.tab === 'string' ? route.query.tab : 'profile')
watch(tab, (value) => void router.replace({ query: { ...route.query, tab: value } }))

const isSelf = computed(() => user.value?.id === auth.me?.id)
const canManage = computed(
  () => user.value !== null && auth.can('user.manage', { tenantId: user.value.tenant_id }),
)
const canSeeAudit = computed(() => auth.canAny('audit.read'))
const siteName = computed(() => new Map(sites.value.map((s) => [s.id, s.name])))

async function load(): Promise<void> {
  error.value = null
  try {
    const found = await usersApi.get(props.id)
    user.value = found
    const [roles, tenantInfo, siteList] = await Promise.all([
      usersApi.roles(props.id),
      found.tenant_id ? tenantsApi.get(found.tenant_id) : Promise.resolve(null),
      found.tenant_id ? sitesApi.list(found.tenant_id) : Promise.resolve([]),
    ])
    assignments.value = roles
    tenant.value = tenantInfo
    sites.value = siteList
    resetProfileForm()
    await Promise.all([loadPolicy(found), loadIdentities()])
  } catch (e) {
    error.value = describe(e)
  }
}

// --- profile ---------------------------------------------------------------------------

const profile = ref({ display_name: '', email: '', can_edit_own_trusted_ips: false })
const profileError = ref<string | null>(null)
const busy = ref(false)

function resetProfileForm(): void {
  if (!user.value) return
  profile.value = {
    display_name: user.value.display_name ?? '',
    email: user.value.email ?? '',
    can_edit_own_trusted_ips: user.value.can_edit_own_trusted_ips,
  }
}

async function saveProfile(): Promise<void> {
  busy.value = true
  profileError.value = null
  try {
    user.value = await usersApi.update(props.id, {
      display_name: profile.value.display_name.trim() || null,
      email: profile.value.email.trim() || null,
      can_edit_own_trusted_ips: profile.value.can_edit_own_trusted_ips,
    })
    message.success(t('common.saved'))
  } catch (e) {
    profileError.value = describe(e)
  } finally {
    busy.value = false
  }
}

async function setActive(active: boolean): Promise<void> {
  try {
    user.value = await usersApi.update(props.id, { is_active: active })
    message.success(t('common.saved'))
  } catch (e) {
    message.error(describe(e))
  }
}

function toggleActive(): void {
  if (!user.value) return
  if (!user.value.is_active) {
    void setActive(true)
    return
  }
  dialog.warning({
    title: t('users.disable'),
    content: t('users.disableConfirm', { name: user.value.username }),
    positiveText: t('users.disable'),
    negativeText: t('common.cancel'),
    onPositiveClick: () => setActive(false),
  })
}

function deleteUser(): void {
  if (!user.value) return
  dialog.warning({
    title: t('users.deleteTitle'),
    content: t('users.deleteConfirm', { name: user.value.username }),
    positiveText: t('common.delete'),
    negativeText: t('common.cancel'),
    onPositiveClick: async () => {
      try {
        await usersApi.remove(props.id)
        message.success(t('common.deleted'))
        await router.replace({ name: 'users' })
      } catch (e) {
        message.error(describe(e))
      }
    },
  })
}

// --- password policy -------------------------------------------------------------------

const INHERIT = '__inherit__'
const effective = ref<EffectivePasswordPolicy | null>(null)
const assignable = ref<PasswordPolicy[]>([])
const policyChoice = ref<string>(INHERIT)
const policyRequireChange = ref(false)
const policyError = ref<string | null>(null)

async function loadPolicy(found: User): Promise<void> {
  effective.value = await usersApi.passwordPolicy(props.id)
  policyChoice.value = found.password_policy_id ?? INHERIT
  policyRequireChange.value = false
  const manage = auth.can('user.manage', { tenantId: found.tenant_id })
  if (manage && auth.canAny('password_policy.manage')) {
    // This tenant's policies plus the system-level ones.
    const all = await passwordPoliciesApi.list(found.tenant_id)
    assignable.value = all.filter((p) => p.tenant_id === null || p.tenant_id === found.tenant_id)
  }
}

/** What "use default" means for this account right now. */
const inherited = computed(() =>
  user.value ? inheritedDefault(assignable.value, user.value.tenant_id) : undefined,
)

const policyOptions = computed<SelectOption[]>(() => [
  {
    label: inherited.value
      ? t('users.policyInheritCurrent', { name: inherited.value.name })
      : t('users.policyInherit'),
    value: INHERIT,
  },
  ...assignable.value.map((p) => ({
    label: p.tenant_id === null ? `${p.name} · ${t('policies.systemLevel')}` : p.name,
    value: p.id,
  })),
])

const policyDirty = computed(
  () =>
    user.value !== null &&
    (policyChoice.value !== (user.value.password_policy_id ?? INHERIT) ||
      policyRequireChange.value),
)

async function assignPolicy(): Promise<void> {
  busy.value = true
  policyError.value = null
  try {
    effective.value = await usersApi.assignPasswordPolicy(
      props.id,
      policyChoice.value === INHERIT ? null : policyChoice.value,
      policyRequireChange.value,
    )
    user.value = await usersApi.get(props.id)
    policyRequireChange.value = false
    message.success(t('common.saved'))
  } catch (e) {
    policyError.value = describe(e)
  } finally {
    busy.value = false
  }
}

function sourceLabel(source: PolicySource | null): string {
  return source ? t(`users.policySource.${source}`) : t('common.none')
}

// --- password / TOTP -------------------------------------------------------------------

const showPassword = ref(false)
const passwordMode = ref<'generate' | 'manual'>('generate')
const newPassword = ref('')
const requireChange = ref(true)
const passwordError = ref<string | null>(null)
/** Shown once after generating; cleared when the dialog closes. */
const generated = ref<string | null>(null)

function openPassword(): void {
  newPassword.value = ''
  passwordMode.value = 'generate'
  requireChange.value = true
  generated.value = null
  passwordError.value = null
  showPassword.value = true
}

watch(showPassword, (open) => {
  if (!open) {
    generated.value = null
    newPassword.value = ''
  }
})

async function resetPassword(): Promise<void> {
  busy.value = true
  passwordError.value = null
  try {
    const result = await usersApi.resetPassword(
      props.id,
      passwordMode.value === 'generate'
        ? { generate: true, require_password_change: requireChange.value }
        : { new_password: newPassword.value, require_password_change: requireChange.value },
    )
    message.success(t('users.resetPasswordDone'), { duration: 6000 })
    if (result.generated_password) generated.value = result.generated_password
    else showPassword.value = false
    user.value = await usersApi.get(props.id)
    effective.value = await usersApi.passwordPolicy(props.id)
  } catch (e) {
    passwordError.value = describe(e)
  } finally {
    newPassword.value = ''
    busy.value = false
  }
}

async function copyGenerated(): Promise<void> {
  if (!generated.value) return
  try {
    await navigator.clipboard.writeText(generated.value)
    message.success(t('users.generatedCopied'))
  } catch {
    message.error(t('users.copyFailed'))
  }
}

function resetTotp(): void {
  if (!user.value) return
  dialog.warning({
    title: t('users.resetTotp'),
    content: t('users.resetTotpConfirm', { name: user.value.username }),
    positiveText: t('users.resetTotp'),
    negativeText: t('common.cancel'),
    onPositiveClick: async () => {
      try {
        await usersApi.resetTotp(props.id)
        message.success(t('users.resetTotpDone'), { duration: 6000 })
        user.value = await usersApi.get(props.id)
      } catch (e) {
        message.error(describe(e))
      }
    },
  })
}

// --- roles -----------------------------------------------------------------------------

const newRole = ref<Role | null>(null)
const newSite = ref<string | null>(null)
const roleError = ref<string | null>(null)

const roleOptions = computed<SelectOption[]>(() =>
  roleChoicesFor(user.value?.tenant_id ?? null).map((r) => ({ label: labels.role(r), value: r })),
)
const siteOptions = computed<SelectOption[]>(() =>
  sites.value.map((s) => ({ label: s.name, value: s.id })),
)
const siteAllowed = computed(() => roleSiteAllowed(newRole.value))
const siteMissing = computed(() => roleSiteMissing(newRole.value, newSite.value))

watch(newRole, () => {
  if (!siteAllowed.value) newSite.value = null
})

function scopeLabel(a: RoleAssignment): string {
  if (a.tenant_id === null) return t('assignments.platform')
  if (a.site_id === null) return t('assignments.tenantWide')
  return siteName.value.get(a.site_id) ?? a.site_id
}

async function addRole(): Promise<void> {
  if (newRole.value === null) return
  busy.value = true
  roleError.value = null
  try {
    await usersApi.addRole(props.id, newRole.value, siteAllowed.value ? newSite.value : null)
    message.success(t('assignments.added'))
    newRole.value = null
    newSite.value = null
    assignments.value = await usersApi.roles(props.id)
    if (isSelf.value) await auth.refresh()
  } catch (e) {
    roleError.value = describe(e)
  } finally {
    busy.value = false
  }
}

function removeRole(a: RoleAssignment): void {
  dialog.warning({
    title: t('assignments.remove'),
    content: t('assignments.removeConfirm', { role: `${labels.role(a.role)} · ${scopeLabel(a)}` }),
    positiveText: t('assignments.remove'),
    negativeText: t('common.cancel'),
    onPositiveClick: async () => {
      try {
        await usersApi.removeRole(props.id, a.id)
        message.success(t('assignments.removed'))
        assignments.value = assignments.value.filter((x) => x.id !== a.id)
        if (isSelf.value) await auth.refresh()
      } catch (e) {
        message.error(describe(e))
      }
    },
  })
}

// One line per row (see PasswordPoliciesView); role pinned left, actions (only for those who
// may manage the account) right.
const roleColumnDefs = (): TableColumnDef<RoleAssignment>[] => [
  {
    key: 'role',
    title: t('assignments.role'),
    defaultVisible: true,
    defaultWidth: 160,
    pin: 'start',
    ellipsis: true,
    render: (row) => labels.role(row.role),
  },
  {
    key: 'scope',
    title: t('assignments.scope'),
    defaultVisible: true,
    defaultWidth: 260,
    ellipsis: true,
    render: (row) => scopeLabel(row),
  },
  {
    key: 'created_at',
    title: t('common.createdAt'),
    defaultVisible: true,
    defaultWidth: 180,
    ellipsis: true,
    render: (row) => labels.dateTime(row.created_at),
  },
  ...(canManage.value
    ? [
        {
          key: 'actions',
          title: t('common.actions'),
          defaultVisible: true,
          defaultWidth: 100,
          pin: 'end' as const,
          className: 'crx-nowrap',
          render: (row: RoleAssignment) =>
            tableButton(t('assignments.remove'), () => removeRole(row), { danger: true }),
        },
      ]
    : []),
]

const roleColumnsCtl = useTableColumns<RoleAssignment>('user_roles', roleColumnDefs, (e) =>
  message.error(t('preferences.saveFailed', { error: describe(e) })),
)

// --- external identities -----------------------------------------------------------------

const isExternal = computed(() => user.value?.account_type === 'external')
const identities = ref<UserIdentity[]>([])

async function loadIdentities(): Promise<void> {
  identities.value = isExternal.value ? await usersApi.identities(props.id) : []
}

function removeIdentity(row: UserIdentity): void {
  dialog.warning({
    title: t('users.unbind'),
    content: t('users.unbindConfirm', { name: row.idp_name }),
    positiveText: t('users.unbind'),
    negativeText: t('common.cancel'),
    onPositiveClick: async () => {
      try {
        await usersApi.removeIdentity(props.id, row.id)
        message.success(t('users.unbindDone'))
        await loadIdentities()
      } catch (e) {
        message.error(describe(e))
      }
    },
  })
}

const identityColumnDefs = (): TableColumnDef<UserIdentity>[] => [
  {
    key: 'idp_name',
    title: t('users.identitySource'),
    defaultVisible: true,
    defaultWidth: 180,
    pin: 'start',
    ellipsis: true,
    render: (row) => `${row.idp_name} · ${t(`idp.types.${row.idp_type}`)}`,
  },
  {
    key: 'subject',
    title: t('users.identitySubject'),
    defaultVisible: true,
    defaultWidth: 220,
    ellipsis: true,
    render: (row) => row.subject,
  },
  {
    key: 'email',
    title: t('users.identityEmail'),
    defaultVisible: true,
    defaultWidth: 200,
    ellipsis: true,
    render: (row) => row.email ?? t('common.none'),
  },
  {
    key: 'last_login_at',
    title: t('users.identityLastLogin'),
    defaultVisible: true,
    defaultWidth: 170,
    ellipsis: true,
    render: (row) => (row.last_login_at ? labels.dateTime(row.last_login_at) : t('users.never')),
  },
  {
    key: 'created_at',
    title: t('users.identityCreated'),
    defaultVisible: false,
    defaultWidth: 170,
    ellipsis: true,
    render: (row) => labels.dateTime(row.created_at),
  },
  ...(canManage.value
    ? [
        {
          key: 'actions',
          title: t('common.actions'),
          defaultVisible: true,
          defaultWidth: 110,
          pin: 'end' as const,
          className: 'crx-nowrap',
          render: (row: UserIdentity) =>
            tableButton(t('users.unbind'), () => removeIdentity(row), {
              danger: true,
              ariaLabel: t('users.unbindLabel', { name: row.idp_name }),
            }),
        },
      ]
    : []),
]

const identityColumnsCtl = useTableColumns<UserIdentity>(
  'user_identities',
  identityColumnDefs,
  (e) => message.error(t('preferences.saveFailed', { error: describe(e) })),
)

// --- trusted IPs -----------------------------------------------------------------------

const trustedSource: TrustedIpSource = {
  load: () => usersApi.trustedIps(props.id),
  save: (entries, confirmLockout) => usersApi.replaceTrustedIps(props.id, entries, confirmLockout),
}

function isLocked(u: User): boolean {
  return u.locked_until !== null && new Date(u.locked_until) > new Date()
}

// --- copy / unlock -----------------------------------------------------------------------

const showCopy = ref(false)

async function unlock(): Promise<void> {
  if (!user.value) return
  try {
    user.value = await usersApi.unlock(props.id)
    message.success(t('users.unlockDone', { name: user.value.username }))
  } catch (e) {
    message.error(describe(e))
  }
}

// The same view is reused when navigating to the copy: load the new account.
watch(
  () => props.id,
  () => void load(),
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
      v-if="user"
      key="user"
      :title="user.display_name ? `${user.display_name} (${user.username})` : user.username"
    >
      <template #header-extra>
        <n-space align="center">
          <n-button
            v-if="canManage"
            size="small"
            :aria-label="t('users.copyUserLabel', { name: user.username })"
            @click="showCopy = true"
          >
            {{ t('users.copyUser') }}
          </n-button>
          <template v-if="canSeeAudit">
            <router-link :to="{ name: 'audit', query: { actor_user_id: user.id } }">
              <n-button
                text
                size="small"
              >
                {{ t('users.auditAsActor') }}
              </n-button>
            </router-link>
            <router-link
              :to="{ name: 'audit', query: { object_type: 'user', object_id: user.id } }"
            >
              <n-button
                text
                size="small"
              >
                {{ t('users.auditAsObject') }}
              </n-button>
            </router-link>
          </template>
        </n-space>
      </template>
      <n-space
        size="small"
        class="gap"
      >
        <status-badge
          :status="user.is_active ? 'valid' : 'unknown'"
          :label="user.is_active ? t('users.active') : t('users.inactive')"
        />
        <template v-if="isLocked(user)">
          <status-badge
            status="urgent"
            :label="t('users.locked')"
            :title="
              user.locked_until
                ? t('users.lockedUntil', { time: labels.dateTime(user.locked_until) })
                : undefined
            "
          />
          <n-button
            v-if="canManage"
            size="tiny"
            type="warning"
            ghost
            :aria-label="t('users.unlockLabel', { name: user.username })"
            @click="unlock"
          >
            {{ t('users.unlock') }}
          </n-button>
        </template>
        <status-badge
          v-if="user.must_change_password"
          status="soon"
          :label="t('users.mustChangePassword')"
        />
        <n-tag
          v-if="isSelf"
          size="small"
          :bordered="false"
        >
          {{ t('users.self') }}
        </n-tag>
      </n-space>

      <n-tabs
        v-model:value="tab"
        type="line"
      >
        <n-tab-pane
          name="profile"
          :tab="t('users.profile')"
        >
          <n-space
            vertical
            size="large"
          >
            <n-descriptions
              :column="1"
              label-placement="left"
            >
              <n-descriptions-item :label="t('users.tenant')">
                {{ user.tenant_id === null ? t('users.platformAccount') : (tenant?.name ?? user.tenant_id) }}
              </n-descriptions-item>
              <n-descriptions-item :label="t('users.accountType')">
                {{ t(`users.accountTypes.${user.account_type}`) }}
              </n-descriptions-item>
              <n-descriptions-item :label="t('users.totp')">
                <status-badge
                  :status="user.totp_enabled ? 'valid' : 'unknown'"
                  :label="user.totp_enabled ? t('account.totpEnabled') : t('account.totpDisabled')"
                />
              </n-descriptions-item>
              <n-descriptions-item :label="t('users.lastLogin')">
                {{ user.last_login_at ? labels.dateTime(user.last_login_at) : t('users.never') }}
              </n-descriptions-item>
              <n-descriptions-item :label="t('common.createdAt')">
                {{ labels.dateTime(user.created_at) }}
              </n-descriptions-item>
            </n-descriptions>

            <n-form
              class="narrow"
              :disabled="!canManage"
              @submit.prevent="saveProfile"
            >
              <n-alert
                v-if="profileError"
                type="error"
                :show-icon="false"
                class="gap"
              >
                {{ profileError }}
              </n-alert>
              <n-form-item :label="t('users.displayName')">
                <n-input
                  v-model:value="profile.display_name"
                  :maxlength="200"
                />
              </n-form-item>
              <n-form-item :label="t('users.email')">
                <n-input v-model:value="profile.email" />
              </n-form-item>
              <n-form-item>
                <n-checkbox v-model:checked="profile.can_edit_own_trusted_ips">
                  {{ t('users.canEditOwnIps') }}
                </n-checkbox>
              </n-form-item>
              <n-button
                v-if="canManage"
                type="primary"
                attr-type="submit"
                :loading="busy"
              >
                {{ t('common.save') }}
              </n-button>
            </n-form>

            <!-- Your own password / TOTP / status are managed under "My account". -->
            <template v-if="canManage && !isSelf">
              <n-text strong>
                {{ t('users.security') }}
              </n-text>
              <n-text
                v-if="isExternal"
                depth="3"
                class="crx-help"
              >
                {{ t('users.externalNoPassword') }}
              </n-text>
              <n-space>
                <n-button
                  v-if="!isExternal"
                  @click="openPassword"
                >
                  {{ t('users.resetPassword') }}
                </n-button>
                <n-button
                  v-if="user.totp_enabled"
                  @click="resetTotp"
                >
                  {{ t('users.resetTotp') }}
                </n-button>
                <n-button
                  :type="user.is_active ? 'warning' : 'success'"
                  ghost
                  @click="toggleActive"
                >
                  {{ user.is_active ? t('users.disable') : t('users.enable') }}
                </n-button>
                <n-button
                  type="error"
                  ghost
                  @click="deleteUser"
                >
                  {{ t('common.delete') }}
                </n-button>
              </n-space>
            </template>
            <router-link
              v-else-if="isSelf"
              :to="{ name: 'account' }"
            >
              {{ t('users.selfHint') }}
            </router-link>
          </n-space>
        </n-tab-pane>

        <n-tab-pane
          name="roles"
          :tab="t('assignments.title')"
        >
          <n-space vertical>
            <n-text
              depth="3"
              class="crx-help"
            >
              {{ t('assignments.sessionsNotice') }}
            </n-text>
            <div class="crx-table-tools">
              <table-column-settings :controller="roleColumnsCtl" />
            </div>
            <n-data-table
              size="small"
              :single-line="true"
              :columns="roleColumnsCtl.tableColumns.value"
              :data="assignments"
              :row-key="(row: RoleAssignment) => row.id"
              :scroll-x="roleColumnsCtl.scrollX.value"
              table-layout="fixed"
              :data-table-key="roleColumnsCtl.tableKey"
            >
              <template #empty>
                {{ t('assignments.empty') }}
              </template>
            </n-data-table>
            <n-alert
              v-if="roleError"
              type="error"
              :show-icon="false"
            >
              {{ roleError }}
            </n-alert>
            <n-form
              v-if="canManage"
              inline
              class="wrap"
              @submit.prevent="addRole"
            >
              <n-form-item :label="t('assignments.role')">
                <n-select
                  v-model:value="newRole"
                  :options="roleOptions"
                  class="select"
                />
              </n-form-item>
              <n-form-item
                v-if="siteAllowed"
                :label="t('assignments.site')"
                :feedback="siteMissing ? t('assignments.siteRequired') : undefined"
                :validation-status="siteMissing ? 'warning' : undefined"
              >
                <n-select
                  v-model:value="newSite"
                  :options="siteOptions"
                  :placeholder="t('assignments.tenantWide')"
                  :clearable="newRole !== 'site_admin'"
                  class="select"
                />
              </n-form-item>
              <n-form-item>
                <n-button
                  type="primary"
                  attr-type="submit"
                  :loading="busy"
                  :disabled="newRole === null || siteMissing"
                >
                  {{ t('assignments.add') }}
                </n-button>
              </n-form-item>
            </n-form>
          </n-space>
        </n-tab-pane>

        <n-tab-pane
          name="password-policy"
          :tab="t('users.passwordPolicy')"
        >
          <n-text
            v-if="effective && !effective.applies"
            depth="3"
          >
            {{ t('users.policyNotApplicable') }}
          </n-text>
          <n-space
            v-else-if="effective"
            vertical
            size="large"
          >
            <n-alert
              v-if="effective.policy?.looser_than_system_default.length"
              type="warning"
              :show-icon="false"
            >
              {{
                t('policies.looserNotice', {
                  fields: effective.policy.looser_than_system_default
                    .map((f) => t(`policies.fields.${f}`))
                    .join(t('common.listSeparator')),
                })
              }}
            </n-alert>
            <n-descriptions
              :column="1"
              label-placement="left"
            >
              <n-descriptions-item :label="t('users.policyEffective')">
                {{ effective.policy?.name ?? t('common.none') }}
                <n-tag
                  size="small"
                  :bordered="false"
                  class="source"
                >
                  {{ sourceLabel(effective.source) }}
                </n-tag>
              </n-descriptions-item>
              <n-descriptions-item :label="t('users.passwordChangedAt')">
                {{ labels.dateTime(effective.password_changed_at) }}
              </n-descriptions-item>
              <n-descriptions-item :label="t('users.passwordExpiresAt')">
                {{
                  effective.password_expires_at
                    ? labels.dateTime(effective.password_expires_at)
                    : t('policies.noExpiry')
                }}
              </n-descriptions-item>
            </n-descriptions>
            <n-form
              v-if="canManage && assignable.length"
              class="narrow"
              @submit.prevent="assignPolicy"
            >
              <n-alert
                v-if="policyError"
                type="error"
                :show-icon="false"
                class="gap"
              >
                {{ policyError }}
              </n-alert>
              <n-form-item
                :label="t('users.policyAssign')"
                :feedback="t('users.policyAssignHint')"
              >
                <n-select
                  v-model:value="policyChoice"
                  :options="policyOptions"
                />
              </n-form-item>
              <n-form-item :show-label="false">
                <n-checkbox v-model:checked="policyRequireChange">
                  {{ t('policies.requireChange') }}
                </n-checkbox>
              </n-form-item>
              <n-button
                type="primary"
                attr-type="submit"
                :loading="busy"
                :disabled="!policyDirty"
              >
                {{ t('common.save') }}
              </n-button>
            </n-form>
          </n-space>
        </n-tab-pane>

        <n-tab-pane
          v-if="isExternal"
          name="identities"
          :tab="t('users.identities')"
        >
          <n-space vertical>
            <div class="crx-table-tools">
              <table-column-settings :controller="identityColumnsCtl" />
            </div>
            <n-data-table
              size="small"
              :single-line="true"
              :columns="identityColumnsCtl.tableColumns.value"
              :data="identities"
              :row-key="(row: UserIdentity) => row.id"
              :scroll-x="identityColumnsCtl.scrollX.value"
              table-layout="fixed"
              :data-table-key="identityColumnsCtl.tableKey"
            >
              <template #empty>
                {{ t('users.noIdentities') }}
              </template>
            </n-data-table>
          </n-space>
        </n-tab-pane>

        <n-tab-pane
          name="trusted-ips"
          :tab="t('trustedIp.title')"
        >
          <trusted-ip-editor
            :source="trustedSource"
            :read-only-hint="t('users.trustedIpReadOnly')"
          />
        </n-tab-pane>
      </n-tabs>
    </n-card>
  </div>

  <user-create-dialog
    v-if="user"
    v-model:show="showCopy"
    :source="user"
  />

  <n-modal
    v-model:show="showPassword"
    preset="card"
    :title="t('users.resetPassword')"
    class="form-modal"
  >
    <!-- After generating: the password is shown once, then forgotten when the dialog closes. -->
    <n-space
      v-if="generated"
      vertical
    >
      <n-alert
        type="warning"
        :show-icon="false"
      >
        {{ t('users.generatedOnce') }}
      </n-alert>
      <n-input
        :value="generated"
        readonly
        class="crx-mono"
        :input-props="{ 'aria-label': t('users.generatedPassword'), autocomplete: 'off' }"
      />
      <n-space justify="end">
        <n-button @click="copyGenerated">
          {{ t('users.copy') }}
        </n-button>
        <n-button
          type="primary"
          @click="showPassword = false"
        >
          {{ t('common.close') }}
        </n-button>
      </n-space>
    </n-space>
    <n-form
      v-else
      @submit.prevent="resetPassword"
    >
      <n-alert
        v-if="passwordError"
        type="error"
        :show-icon="false"
        class="gap"
      >
        {{ passwordError }}
      </n-alert>
      <n-form-item :show-label="false">
        <n-radio-group
          v-model:value="passwordMode"
          name="password-mode"
        >
          <n-space vertical>
            <n-radio value="generate">
              {{ t('users.generatePassword') }}
            </n-radio>
            <n-radio value="manual">
              {{ t('users.typePassword') }}
            </n-radio>
          </n-space>
        </n-radio-group>
      </n-form-item>
      <template v-if="passwordMode === 'manual'">
        <n-form-item :label="t('users.newPassword')">
          <n-input
            v-model:value="newPassword"
            type="password"
            show-password-on="click"
            autocomplete="new-password"
          />
        </n-form-item>
        <password-requirements
          v-if="effective?.rules && user"
          :rules="effective.rules"
          :password="newPassword"
          :username="user.username"
        />
      </template>
      <n-text
        v-else
        depth="3"
        class="crx-help block"
      >
        {{ t('users.generateHint') }}
      </n-text>
      <n-form-item
        :show-label="false"
        :feedback="t('users.resetSessionsNotice')"
      >
        <n-checkbox v-model:checked="requireChange">
          {{ t('users.mustChangePassword') }}
        </n-checkbox>
      </n-form-item>
      <n-space justify="end">
        <n-button @click="showPassword = false">
          {{ t('common.cancel') }}
        </n-button>
        <n-button
          type="primary"
          attr-type="submit"
          :loading="busy"
          :disabled="passwordMode === 'manual' && !newPassword"
        >
          {{ t('users.resetPassword') }}
        </n-button>
      </n-space>
    </n-form>
  </n-modal>
</template>

<style scoped>
.stack {
  display: flex;
  flex-direction: column;
  gap: 16px;
}

.gap {
  margin-bottom: 12px;
}

.narrow {
  max-width: 420px;
}

.wrap {
  flex-wrap: wrap;
}

.select {
  width: 220px;
}

.source {
  margin-left: 8px;
}

.block {
  display: block;
  margin-bottom: 12px;
}
</style>
