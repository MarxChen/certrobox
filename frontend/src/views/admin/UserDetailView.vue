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
  NSelect,
  NSpace,
  NTabPane,
  NTabs,
  NTag,
  NText,
  useDialog,
  useMessage,
  type DataTableColumns,
  type SelectOption,
} from 'naive-ui'
import { computed, h, onMounted, ref, watch } from 'vue'
import { useI18n } from 'vue-i18n'
import { useRoute, useRouter } from 'vue-router'

import { sitesApi, tenantsApi, type Site, type Tenant } from '@/api/tenants'
import { usersApi, type RoleAssignment, type User } from '@/api/users'
import type { Role } from '@/auth/permissions'
import StatusBadge from '@/components/StatusBadge.vue'
import TrustedIpEditor from '@/components/TrustedIpEditor.vue'
import { useApiError } from '@/composables/useApiError'
import { useLabels } from '@/composables/useLabels'
import type { TrustedIpSource } from '@/composables/useTrustedIpEditor'
import { useAuthStore } from '@/stores/auth'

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

// --- password / TOTP -------------------------------------------------------------------

const showPassword = ref(false)
const newPassword = ref('')
const passwordError = ref<string | null>(null)

function openPassword(): void {
  newPassword.value = ''
  passwordError.value = null
  showPassword.value = true
}

async function resetPassword(): Promise<void> {
  busy.value = true
  passwordError.value = null
  try {
    await usersApi.resetPassword(props.id, newPassword.value)
    showPassword.value = false
    message.success(t('users.resetPasswordDone'), { duration: 6000 })
    user.value = await usersApi.get(props.id)
  } catch (e) {
    passwordError.value = describe(e)
  } finally {
    newPassword.value = ''
    busy.value = false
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

/** Roles an account may hold (mirrors validate_assignment_scope in app/auth/rbac.py). */
const roleChoices = computed<Role[]>(() =>
  user.value?.tenant_id === null
    ? ['system_admin', 'auditor']
    : ['tenant_admin', 'site_admin', 'operator', 'readonly', 'auditor'],
)
const SITE_REQUIRED: readonly Role[] = ['site_admin']
const SITE_OPTIONAL: readonly Role[] = ['operator', 'readonly']

const newRole = ref<Role | null>(null)
const newSite = ref<string | null>(null)
const roleError = ref<string | null>(null)

const roleOptions = computed<SelectOption[]>(() =>
  roleChoices.value.map((r) => ({ label: labels.role(r), value: r })),
)
const siteOptions = computed<SelectOption[]>(() =>
  sites.value.map((s) => ({ label: s.name, value: s.id })),
)
const siteAllowed = computed(
  () => newRole.value !== null && [...SITE_REQUIRED, ...SITE_OPTIONAL].includes(newRole.value),
)
const siteMissing = computed(
  () => newRole.value !== null && SITE_REQUIRED.includes(newRole.value) && newSite.value === null,
)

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

const roleColumns = computed<DataTableColumns<RoleAssignment>>(() => [
  { title: t('assignments.role'), key: 'role', render: (row) => labels.role(row.role) },
  { title: t('assignments.scope'), key: 'scope', render: (row) => scopeLabel(row) },
  { title: t('common.createdAt'), key: 'created_at', render: (row) => labels.dateTime(row.created_at) },
  ...(canManage.value
    ? [
        {
          title: t('common.actions'),
          key: 'actions',
          render: (row: RoleAssignment) =>
            h(
              NButton,
              { size: 'tiny', type: 'error', ghost: true, onClick: () => removeRole(row) },
              () => t('assignments.remove'),
            ),
        },
      ]
    : []),
])

// --- trusted IPs -----------------------------------------------------------------------

const trustedSource: TrustedIpSource = {
  load: () => usersApi.trustedIps(props.id),
  save: (entries, confirmLockout) => usersApi.replaceTrustedIps(props.id, entries, confirmLockout),
}

function isLocked(u: User): boolean {
  return u.locked_until !== null && new Date(u.locked_until) > new Date()
}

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
        <n-space v-if="canSeeAudit">
          <router-link :to="{ name: 'audit', query: { actor_user_id: user.id } }">
            <n-button
              text
              size="small"
            >
              {{ t('users.auditAsActor') }}
            </n-button>
          </router-link>
          <router-link :to="{ name: 'audit', query: { object_type: 'user', object_id: user.id } }">
            <n-button
              text
              size="small"
            >
              {{ t('users.auditAsObject') }}
            </n-button>
          </router-link>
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
        <status-badge
          v-if="isLocked(user)"
          status="urgent"
          :label="t('users.locked')"
        />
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
              <n-space>
                <n-button @click="openPassword">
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
            <n-data-table
              size="small"
              :single-line="true"
              :columns="roleColumns"
              :data="assignments"
              :row-key="(row: RoleAssignment) => row.id"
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

  <n-modal
    v-model:show="showPassword"
    preset="card"
    :title="t('users.resetPassword')"
    class="form-modal"
  >
    <n-form @submit.prevent="resetPassword">
      <n-alert
        v-if="passwordError"
        type="error"
        :show-icon="false"
        class="gap"
      >
        {{ passwordError }}
      </n-alert>
      <n-form-item
        :label="t('users.newPassword')"
        :feedback="t('users.initialPasswordHint')"
      >
        <n-input
          v-model:value="newPassword"
          type="password"
          show-password-on="click"
          autocomplete="new-password"
        />
      </n-form-item>
      <n-space justify="end">
        <n-button @click="showPassword = false">
          {{ t('common.cancel') }}
        </n-button>
        <n-button
          type="primary"
          attr-type="submit"
          :loading="busy"
          :disabled="!newPassword"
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
</style>
