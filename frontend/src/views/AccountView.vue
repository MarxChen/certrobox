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
  NSpace,
  NTag,
  NText,
  useMessage,
} from 'naive-ui'
import { computed, ref } from 'vue'
import { useI18n } from 'vue-i18n'
import { useRouter } from 'vue-router'

import { authApi } from '@/api/auth'
import TrustedIpEditor from '@/components/TrustedIpEditor.vue'
import { useApiError } from '@/composables/useApiError'
import type { TrustedIpSource } from '@/composables/useTrustedIpEditor'
import { useAuthStore } from '@/stores/auth'

const i18n = useI18n()
const { t } = i18n
const router = useRouter()
const message = useMessage()
const auth = useAuthStore()
const describe = useApiError()

const me = computed(() => auth.me)
const mustChangePassword = computed(() => auth.restriction === 'password_change_required')

function roleLabel(role: string): string {
  const key = `roles.${role}`
  return i18n.te(key) ? t(key) : role
}

// --- password --------------------------------------------------------------------------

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
          <n-text depth="3">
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
          <n-tag :type="me.totp_enabled ? 'success' : 'default'">
            {{ me.totp_enabled ? t('account.totpEnabled') : t('account.totpDisabled') }}
          </n-tag>
          <n-button
            v-if="!me.totp_enabled"
            size="small"
            @click="router.push({ name: 'totp-setup' })"
          >
            {{ t('account.enableTotp') }}
          </n-button>
        </n-space>
        <template v-if="me.totp_enabled">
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
              <n-button
                attr-type="submit"
                :disabled="disableCode.length !== 6"
              >
                {{ t('account.disableTotp') }}
              </n-button>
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
  margin-bottom: 12px;
}
</style>
