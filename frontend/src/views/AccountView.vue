<script setup lang="ts">
import {
  NAlert,
  NButton,
  NCard,
  NDescriptions,
  NDescriptionsItem,
  NForm,
  NFormItem,
  NInput,
  NRadioButton,
  NRadioGroup,
  NSpace,
  NTag,
  NText,
  useMessage,
} from 'naive-ui'
import { computed, onMounted, ref } from 'vue'
import { useI18n } from 'vue-i18n'
import { useRouter } from 'vue-router'

import { authApi, type TableDensity, type ThemePreference } from '@/api/auth'
import type { EffectivePasswordPolicy } from '@/api/passwordPolicies'
import ActionButton from '@/components/ActionButton.vue'
import PasswordRequirements from '@/components/PasswordRequirements.vue'
import StatusBadge from '@/components/StatusBadge.vue'
import { useLabels } from '@/composables/useLabels'
import TrustedIpEditor from '@/components/TrustedIpEditor.vue'
import { useApiError } from '@/composables/useApiError'
import { usePreferenceActions } from '@/composables/usePreferenceActions'
import type { TrustedIpSource } from '@/composables/useTrustedIpEditor'
import { useAuthStore } from '@/stores/auth'
import { TABLE_DENSITIES, THEME_PREFERENCES, usePreferencesStore } from '@/stores/preferences'

const i18n = useI18n()
const { t } = i18n
const router = useRouter()
const message = useMessage()
const auth = useAuthStore()
const describe = useApiError()
const labels = useLabels()

const prefs = usePreferencesStore()
const prefActions = usePreferenceActions()

const me = computed(() => auth.me)
const mustChangePassword = computed(() => auth.restriction === 'password_change_required')

function roleLabel(role: string): string {
  const key = `roles.${role}`
  return i18n.te(key) ? t(key) : role
}

// --- password --------------------------------------------------------------------------

/** Rules of the caller's effective password policy (null for SSO-only accounts). */
const policy = ref<EffectivePasswordPolicy | null>(null)

onMounted(async () => {
  try {
    policy.value = await authApi.passwordPolicy()
  } catch {
    // The form still works; the server checks the rules either way.
  }
})

const currentPassword = ref('')
const newPassword = ref('')
const confirmPassword = ref('')
const passwordError = ref<string | null>(null)
const passwordBusy = ref(false)

async function changePassword(): Promise<void> {
  passwordError.value = null
  if (newPassword.value !== confirmPassword.value) {
    passwordError.value = t('account.passwordMismatch')
    return
  }
  passwordBusy.value = true
  try {
    await authApi.changePassword(currentPassword.value, newPassword.value)
    // Every session, including this one, was signed out by the server.
    auth.clear()
    await router.replace({ name: 'login' })
  } catch (e) {
    passwordError.value = describe(e)
  } finally {
    currentPassword.value = ''
    newPassword.value = ''
    confirmPassword.value = ''
    passwordBusy.value = false
  }
}

// --- TOTP ------------------------------------------------------------------------------

const disableCode = ref('')
const totpError = ref<string | null>(null)

async function disableTotp(): Promise<void> {
  totpError.value = null
  try {
    await authApi.totpDisable(disableCode.value)
    message.success(t('account.totpDisabledDone'))
    await auth.refresh()
  } catch (e) {
    totpError.value = describe(e)
  } finally {
    disableCode.value = ''
  }
}

// --- trusted IPs -----------------------------------------------------------------------

const trustedSource: TrustedIpSource = {
  load: () => authApi.trustedIps(),
  save: (entries, confirmLockout) => authApi.replaceTrustedIps(entries, confirmLockout),
}
</script>

<template>
  <n-space
    v-if="me"
    vertical
    size="large"
    class="account"
  >
    <n-alert
      v-if="mustChangePassword"
      type="warning"
    >
      {{ t('account.mustChangePassword') }}
    </n-alert>

    <n-card :title="t('account.profile')">
      <n-descriptions
        :column="1"
        label-placement="left"
      >
        <n-descriptions-item :label="t('account.username')">
          {{ me.username }}
        </n-descriptions-item>
        <n-descriptions-item
          v-if="me.display_name"
          :label="t('account.displayName')"
        >
          {{ me.display_name }}
        </n-descriptions-item>
        <n-descriptions-item
          v-if="me.email"
          :label="t('account.email')"
        >
          {{ me.email }}
        </n-descriptions-item>
        <n-descriptions-item :label="t('account.roles')">
          <n-space v-if="me.roles.length">
            <n-tag
              v-for="(grant, i) in me.roles"
              :key="i"
              size="small"
            >
              {{ roleLabel(grant.role) }}{{ grant.tenant_id === null ? ` · ${t('account.platform')}` : '' }}
            </n-tag>
          </n-space>
          <n-text
            v-else
            depth="3"
          >
            {{ t('account.noRoles') }}
          </n-text>
        </n-descriptions-item>
      </n-descriptions>
    </n-card>

    <n-card :title="t('account.password')">
      <n-form
        class="narrow"
        @submit.prevent="changePassword"
      >
        <n-alert
          v-if="passwordError"
          type="error"
          :show-icon="false"
          class="gap"
        >
          {{ passwordError }}
        </n-alert>
        <n-form-item :label="t('account.currentPassword')">
          <n-input
            v-model:value="currentPassword"
            type="password"
            autocomplete="current-password"
          />
        </n-form-item>
        <n-form-item :label="t('account.newPassword')">
          <n-input
            v-model:value="newPassword"
            type="password"
            autocomplete="new-password"
          />
        </n-form-item>
        <password-requirements
          v-if="policy?.rules"
          :rules="policy.rules"
          :password="newPassword"
          :username="me.username"
        />
        <n-text
          v-if="policy?.password_expires_at"
          depth="3"
          class="crx-help expiry"
        >
          {{ t('account.passwordExpiresAt', { date: labels.dateTime(policy.password_expires_at) }) }}
        </n-text>
        <n-form-item :label="t('account.confirmPassword')">
          <n-input
            v-model:value="confirmPassword"
            type="password"
            autocomplete="new-password"
          />
        </n-form-item>
        <n-space
          vertical
          size="small"
        >
          <n-text
            depth="3"
            class="crx-help"
          >
            {{ t('account.passwordHint') }}
          </n-text>
          <n-button
            type="primary"
            attr-type="submit"
            :loading="passwordBusy"
            :disabled="!currentPassword || !newPassword || !confirmPassword"
          >
            {{ t('account.changePassword') }}
          </n-button>
        </n-space>
      </n-form>
    </n-card>

    <n-card
      v-if="!mustChangePassword"
      :title="t('account.totp')"
    >
      <n-space vertical>
        <n-space align="center">
          <status-badge
            :status="me.totp_enabled ? 'valid' : 'unknown'"
            :label="me.totp_enabled ? t('account.totpEnabled') : t('account.totpDisabled')"
          />
          <action-button
            v-if="!me.totp_enabled"
            size="small"
            @click="router.push({ name: 'totp-setup' })"
          >
            {{ t('account.enableTotp') }}
          </action-button>
        </n-space>
        <n-text
          v-if="me.totp_enabled && me.totp_required"
          depth="3"
          class="crx-help"
        >
          {{ t('account.totpRequired') }}
        </n-text>
        <template v-else-if="me.totp_enabled">
          <n-alert
            v-if="totpError"
            type="error"
            :show-icon="false"
          >
            {{ totpError }}
          </n-alert>
          <n-form
            inline
            @submit.prevent="disableTotp"
          >
            <n-form-item :label="t('account.disableTotpPrompt')">
              <n-input
                v-model:value="disableCode"
                :maxlength="6"
                autocomplete="one-time-code"
                :input-props="{ inputmode: 'numeric' }"
              />
            </n-form-item>
            <n-form-item>
              <action-button
                attr-type="submit"
                :disabled="disableCode.length !== 6"
              >
                {{ t('account.disableTotp') }}
              </action-button>
            </n-form-item>
          </n-form>
        </template>
      </n-space>
    </n-card>

    <n-card
      v-if="!mustChangePassword"
      :title="t('trustedIp.title')"
    >
      <trusted-ip-editor :source="trustedSource" />
    </n-card>

    <n-card :title="t('preferences.title')">
      <n-form
        label-placement="left"
        label-width="auto"
      >
        <n-form-item :label="t('theme.label')">
          <n-radio-group
            :value="prefs.theme"
            name="theme"
            @update:value="(v: ThemePreference) => prefActions.setTheme(v)"
          >
            <n-radio-button
              v-for="option in THEME_PREFERENCES"
              :key="option"
              :value="option"
              :label="t(`theme.${option}`)"
            />
          </n-radio-group>
        </n-form-item>
        <n-form-item :label="t('density.label')">
          <n-radio-group
            :value="prefs.tableDensity"
            name="table-density"
            @update:value="(v: TableDensity) => prefActions.setTableDensity(v)"
          >
            <n-radio-button
              v-for="option in TABLE_DENSITIES"
              :key="option"
              :value="option"
              :label="t(`density.${option}`)"
            />
          </n-radio-group>
        </n-form-item>
      </n-form>
      <n-text
        depth="3"
        class="crx-help"
      >
        {{ t('preferences.hint') }}
      </n-text>
    </n-card>
  </n-space>
</template>

<style scoped>
.account {
  max-width: 760px;
}

.narrow {
  max-width: 380px;
}

.gap {
  margin-bottom: var(--space-3);
}

.expiry {
  display: block;
  margin-bottom: var(--space-3);
}
</style>
