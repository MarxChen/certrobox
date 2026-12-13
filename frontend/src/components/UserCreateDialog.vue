<script setup lang="ts">
/**
 * New-user dialog, also used to copy an account. Copying pre-fills the customer (fixed), the
 * role assignments and the password rule, and offers the source's trusted IP list; username,
 * display name, email and password are always entered again (the password may be generated).
 * TOTP keys, sign-in history and lockout state are never copied: the API does not take them.
 */
import {
  NAlert,
  NButton,
  NCheckbox,
  NForm,
  NFormItem,
  NInput,
  NModal,
  NRadio,
  NRadioGroup,
  NSelect,
  NSpace,
  NTag,
  NText,
  useMessage,
  type SelectOption,
} from 'naive-ui'
import { computed, ref, watch } from 'vue'
import { useI18n } from 'vue-i18n'
import { useRouter } from 'vue-router'

import {
  inheritedDefault,
  passwordPoliciesApi,
  type PasswordPolicy,
} from '@/api/passwordPolicies'
import { sitesApi, tenantsApi, type Site, type Tenant } from '@/api/tenants'
import type { AccountType } from '@/api/auth'
import { usersApi, type RoleAssignmentInput, type User, type UserCreated } from '@/api/users'
import type { Role } from '@/auth/permissions'
import { roleChoicesFor, siteAllowed, siteMissing } from '@/auth/roleScopes'
import ActionButton from '@/components/ActionButton.vue'
import PasswordRequirements from '@/components/PasswordRequirements.vue'
import { useApiError } from '@/composables/useApiError'
import { useLabels } from '@/composables/useLabels'
import { useAuthStore } from '@/stores/auth'

const PLATFORM = '__platform__'
const INHERIT = '__inherit__'

const show = defineModel<boolean>('show', { required: true })
const props = defineProps<{ source?: User | null }>()
const emit = defineEmits<{ created: [user: UserCreated] }>()

const { t } = useI18n()
const router = useRouter()
const message = useMessage()
const auth = useAuthStore()
const describe = useApiError()
const labels = useLabels()

const tenants = ref<Tenant[]>([])
const sites = ref<Site[]>([])
const policies = ref<PasswordPolicy[]>([])
const error = ref<string | null>(null)
const saving = ref(false)

/** PLATFORM or a tenant id. */
const scope = ref<string | null>(null)
const tenantId = computed(() => (scope.value === PLATFORM ? null : scope.value))

const accountType = ref<AccountType>('local')
const external = computed(() => accountType.value === 'external')
const username = ref('')
const displayName = ref('')
const email = ref('')
const passwordMode = ref<'generate' | 'manual'>('generate')
const password = ref('')
const policyChoice = ref<string>(INHERIT)
const canEditOwnIps = ref(false)
const roles = ref<RoleAssignmentInput[]>([])
const copyTrustedIps = ref(false)
const sourceIpCount = ref(0)

/** Shown once after the account was created with a generated password. */
const generated = ref<string | null>(null)
const created = ref<UserCreated | null>(null)

const copying = computed(() => props.source != null)
const canCopyIps = computed(() => auth.can('trusted_ip.manage', { tenantId: tenantId.value }))
const seesPolicies = computed(() => auth.canAny('password_policy.manage'))

/** Where the caller may create accounts: platform and/or specific tenants. */
const scopeOptions = computed<SelectOption[]>(() => [
  ...(auth.can('user.manage', { tenantId: null })
    ? [{ label: t('users.platformAccount'), value: PLATFORM }]
    : []),
  ...tenants.value
    .filter((x) => auth.can('user.manage', { tenantId: x.id }))
    .map((x) => ({ label: x.name, value: x.id })),
])

// --- password rule -------------------------------------------------------------------------

const inherited = computed(() => inheritedDefault(policies.value, tenantId.value))
const policyOptions = computed<SelectOption[]>(() => [
  {
    label: inherited.value
      ? t('users.policyInheritCurrent', { name: inherited.value.name })
      : t('users.policyInherit'),
    value: INHERIT,
  },
  ...policies.value.map((p) => ({
    label: p.tenant_id === null ? `${p.name} · ${t('policies.systemLevel')}` : p.name,
    value: p.id,
  })),
])
/** Rules shown while typing (the stored rules; the server applies the floor and checks again). */
const selectedPolicy = computed(() =>
  policyChoice.value === INHERIT
    ? inherited.value
    : policies.value.find((p) => p.id === policyChoice.value),
)

// --- roles -------------------------------------------------------------------------------

const newRole = ref<Role | null>(null)
const newSite = ref<string | null>(null)
const siteName = computed(() => new Map(sites.value.map((s) => [s.id, s.name])))
// System administrators must be local accounts (emergency local sign-in).
const roleOptions = computed<SelectOption[]>(() =>
  roleChoicesFor(tenantId.value)
    .filter((r) => !(external.value && r === 'system_admin'))
    .map((r) => ({ label: labels.role(r), value: r })),
)

watch(external, (value) => {
  if (value) roles.value = roles.value.filter((r) => r.role !== 'system_admin')
})
const siteOptions = computed<SelectOption[]>(() =>
  sites.value.map((s) => ({ label: s.name, value: s.id })),
)
const newSiteAllowed = computed(() => siteAllowed(newRole.value))
const newSiteMissing = computed(() => siteMissing(newRole.value, newSite.value))

watch(newRole, () => {
  if (!newSiteAllowed.value) newSite.value = null
})

function roleText(r: RoleAssignmentInput): string {
  if (tenantId.value === null) return `${labels.role(r.role)} · ${t('assignments.platform')}`
  const where =
    r.site_id === null ? t('assignments.tenantWide') : (siteName.value.get(r.site_id) ?? r.site_id)
  return `${labels.role(r.role)} · ${where}`
}

function addRole(): void {
  if (newRole.value === null || newSiteMissing.value) return
  const entry = { role: newRole.value, site_id: newSiteAllowed.value ? newSite.value : null }
  if (!roles.value.some((r) => r.role === entry.role && r.site_id === entry.site_id)) {
    roles.value = [...roles.value, entry]
  }
  newRole.value = null
  newSite.value = null
}

function removeRole(index: number): void {
  roles.value = roles.value.filter((_, i) => i !== index)
}

// --- loading -------------------------------------------------------------------------------

/** Sites and password rules of the chosen scope. */
async function loadScope(): Promise<void> {
  const id = tenantId.value
  const [siteList, policyList] = await Promise.all([
    id ? sitesApi.list(id) : Promise.resolve([]),
    seesPolicies.value ? passwordPoliciesApi.list(id) : Promise.resolve([]),
  ])
  sites.value = siteList
  policies.value = policyList.filter((p) => p.tenant_id === null || p.tenant_id === id)
}

/** Choosing another customer drops what belonged to the previous one. */
async function changeScope(value: string): Promise<void> {
  scope.value = value
  roles.value = []
  policyChoice.value = INHERIT
  try {
    await loadScope()
  } catch (e) {
    error.value = describe(e)
  }
}

function reset(): void {
  accountType.value = 'local'
  username.value = ''
  displayName.value = ''
  email.value = ''
  passwordMode.value = 'generate'
  password.value = ''
  policyChoice.value = INHERIT
  canEditOwnIps.value = false
  roles.value = []
  copyTrustedIps.value = false
  sourceIpCount.value = 0
  newRole.value = null
  newSite.value = null
  generated.value = null
  created.value = null
  error.value = null
}

async function open(): Promise<void> {
  reset()
  try {
    if (!tenants.value.length) tenants.value = await tenantsApi.list()
    const source = props.source
    if (source) {
      accountType.value = source.account_type
      scope.value = source.tenant_id ?? PLATFORM
      policyChoice.value = source.password_policy_id ?? INHERIT
      canEditOwnIps.value = source.can_edit_own_trusted_ips
      const [assigned, ips] = await Promise.all([
        usersApi.roles(source.id),
        canCopyIps.value ? usersApi.trustedIps(source.id) : Promise.resolve(null),
      ])
      roles.value = assigned.map((a) => ({ role: a.role, site_id: a.site_id }))
      sourceIpCount.value = ips?.entries.length ?? 0
      copyTrustedIps.value = sourceIpCount.value > 0
    } else {
      const first = scopeOptions.value.find((o) => o.value !== PLATFORM) ?? scopeOptions.value[0]
      scope.value = typeof first?.value === 'string' ? first.value : null
    }
    await loadScope()
  } catch (e) {
    error.value = describe(e)
  }
}

// Immediate: the dialog may be mounted already open. Declared after everything open() uses.
watch(
  show,
  (value) => {
    if (value) void open()
    else {
      // Forget the generated password and anything typed once the dialog closes.
      generated.value = null
      password.value = ''
    }
  },
  { immediate: true },
)

// --- submit --------------------------------------------------------------------------------

const canSubmit = computed(
  () =>
    scope.value !== null &&
    username.value.trim() !== '' &&
    (external.value
      ? email.value.trim() !== ''
      : passwordMode.value === 'generate' || password.value !== ''),
)

async function submit(): Promise<void> {
  if (!canSubmit.value) return
  saving.value = true
  error.value = null
  try {
    const result = await usersApi.create({
      username: username.value.trim(),
      account_type: accountType.value,
      password: !external.value && passwordMode.value === 'manual' ? password.value : null,
      generate_password: !external.value && passwordMode.value === 'generate',
      tenant_id: tenantId.value,
      password_policy_id:
        external.value || policyChoice.value === INHERIT ? null : policyChoice.value,
      display_name: displayName.value.trim() || null,
      email: email.value.trim() || null,
      can_edit_own_trusted_ips: canEditOwnIps.value,
      roles: roles.value,
      copied_from: props.source?.id ?? null,
      copy_trusted_ips: copying.value && copyTrustedIps.value,
    })
    emit('created', result)
    if (result.generated_password) {
      created.value = result
      generated.value = result.generated_password
    } else {
      message.success(t('users.createdDone'))
      show.value = false
      await openUser(result)
    }
  } catch (e) {
    error.value = describe(e)
  } finally {
    password.value = ''
    saving.value = false
  }
}

async function openUser(user: UserCreated | null): Promise<void> {
  if (!user) return
  show.value = false
  await router.push({ name: 'user-detail', params: { id: user.id } })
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
</script>

<template>
  <n-modal
    v-model:show="show"
    preset="card"
    :title="source ? t('users.copyTitle', { name: source.username }) : t('users.create')"
    class="form-modal"
  >
    <!-- After creating with a generated password: shown once, forgotten on close. -->
    <n-space
      v-if="generated"
      vertical
    >
      <n-alert
        type="warning"
        :show-icon="false"
      >
        {{ t('users.createdGenerated') }}
      </n-alert>
      <n-input
        :value="generated"
        readonly
        class="crx-mono"
        :input-props="{ 'aria-label': t('users.generatedPassword'), autocomplete: 'off' }"
      />
      <n-space justify="end">
        <action-button @click="copyGenerated">
          {{ t('users.copy') }}
        </action-button>
        <action-button @click="openUser(created)">
          {{ t('users.openCreated') }}
        </action-button>
        <n-button
          type="primary"
          @click="show = false"
        >
          {{ t('common.close') }}
        </n-button>
      </n-space>
    </n-space>

    <n-form
      v-else
      @submit.prevent="submit"
    >
      <n-alert
        v-if="source"
        type="info"
        :show-icon="false"
        class="gap"
      >
        {{ t('users.copyHint') }}
      </n-alert>
      <n-alert
        v-if="error"
        type="error"
        :show-icon="false"
        class="gap"
      >
        {{ error }}
      </n-alert>
      <n-form-item :label="t('users.tenant')">
        <n-select
          :value="scope"
          :options="scopeOptions"
          :disabled="copying"
          @update:value="changeScope"
        />
      </n-form-item>
      <n-form-item
        :label="t('users.accountType')"
        :feedback="external ? t('users.accountTypeHint') : undefined"
      >
        <n-radio-group
          v-model:value="accountType"
          name="account-type"
          :disabled="copying"
        >
          <n-space>
            <n-radio value="local">
              {{ t('users.accountTypes.local') }}
            </n-radio>
            <n-radio value="external">
              {{ t('users.accountTypes.external') }}
            </n-radio>
          </n-space>
        </n-radio-group>
      </n-form-item>
      <n-form-item :label="t('users.username')">
        <n-input
          v-model:value="username"
          :maxlength="150"
          autocomplete="off"
        />
      </n-form-item>
      <n-form-item :label="t('users.displayName')">
        <n-input
          v-model:value="displayName"
          :maxlength="200"
        />
      </n-form-item>
      <n-form-item
        :label="t('users.email')"
        :feedback="external && !email.trim() ? t('users.emailRequired') : undefined"
      >
        <n-input
          v-model:value="email"
          autocomplete="off"
        />
      </n-form-item>

      <n-form-item
        v-if="!external"
        :label="t('users.initialPassword')"
        :feedback="t('users.initialPasswordHint')"
      >
        <n-radio-group
          v-model:value="passwordMode"
          name="initial-password-mode"
        >
          <n-space vertical>
            <n-radio value="generate">
              {{ t('users.generateInitial') }}
            </n-radio>
            <n-radio value="manual">
              {{ t('users.typeInitial') }}
            </n-radio>
          </n-space>
        </n-radio-group>
      </n-form-item>
      <template v-if="!external && passwordMode === 'manual'">
        <n-form-item
          :label="t('users.initialPassword')"
          :show-label="false"
        >
          <n-input
            v-model:value="password"
            type="password"
            show-password-on="click"
            autocomplete="new-password"
            :input-props="{ 'aria-label': t('users.initialPassword') }"
          />
        </n-form-item>
        <password-requirements
          v-if="selectedPolicy"
          :rules="selectedPolicy"
          :password="password"
          :username="username"
        />
      </template>

      <n-form-item
        v-if="!external && policies.length"
        :label="t('users.policyAssign')"
        :feedback="t('users.policyAssignHint')"
      >
        <n-select
          v-model:value="policyChoice"
          :options="policyOptions"
        />
      </n-form-item>

      <n-form-item
        :label="t('assignments.title')"
        :feedback="tenantId ? t('users.rolesHint') : undefined"
      >
        <n-space vertical>
          <n-space
            v-if="roles.length"
            size="small"
          >
            <n-tag
              v-for="(r, index) in roles"
              :key="`${r.role}:${r.site_id ?? ''}`"
              closable
              @close="removeRole(index)"
            >
              {{ roleText(r) }}
            </n-tag>
          </n-space>
          <n-text
            v-else
            depth="3"
            class="crx-help"
          >
            {{ t('users.noRolesYet') }}
          </n-text>
          <n-space
            align="center"
            :wrap="true"
          >
            <n-select
              v-model:value="newRole"
              :options="roleOptions"
              :placeholder="t('assignments.role')"
              class="select"
            />
            <n-select
              v-if="newSiteAllowed"
              v-model:value="newSite"
              :options="siteOptions"
              :placeholder="t('assignments.tenantWide')"
              :clearable="newRole !== 'site_admin'"
              class="select"
            />
            <action-button
              :disabled="newRole === null || newSiteMissing"
              @click="addRole"
            >
              {{ t('users.addRole') }}
            </action-button>
          </n-space>
          <n-text
            v-if="newSiteMissing"
            depth="3"
            class="crx-help"
          >
            {{ t('assignments.siteRequired') }}
          </n-text>
        </n-space>
      </n-form-item>

      <n-form-item :show-label="false">
        <n-checkbox v-model:checked="canEditOwnIps">
          {{ t('users.canEditOwnIps') }}
        </n-checkbox>
      </n-form-item>
      <n-form-item
        v-if="source"
        :show-label="false"
        :feedback="
          !canCopyIps
            ? t('users.copyTrustedIpsDenied')
            : sourceIpCount === 0
              ? t('users.copyTrustedIpsNone')
              : undefined
        "
      >
        <n-checkbox
          v-model:checked="copyTrustedIps"
          :disabled="!canCopyIps || sourceIpCount === 0"
        >
          {{ t('users.copyTrustedIps', { n: sourceIpCount }) }}
        </n-checkbox>
      </n-form-item>

      <n-space justify="end">
        <action-button @click="show = false">
          {{ t('common.cancel') }}
        </action-button>
        <n-button
          type="primary"
          attr-type="submit"
          :loading="saving"
          :disabled="!canSubmit"
        >
          {{ t('common.create') }}
        </n-button>
      </n-space>
    </n-form>
  </n-modal>
</template>

<style scoped>
.gap {
  margin-bottom: var(--space-3);
}

.select {
  width: 200px;
}
</style>
