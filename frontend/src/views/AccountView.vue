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
  useDialog,
  useMessage,
} from 'naive-ui'
import { computed, onMounted, ref } from 'vue'
import { useI18n } from 'vue-i18n'
import { useRouter } from 'vue-router'

import { authApi, type TrustedIPInput, type TrustedIPList } from '@/api/auth'
import { ApiError } from '@/api/client'
import { useApiError } from '@/composables/useApiError'
import { useAuthStore } from '@/stores/auth'

const i18n = useI18n()
const { t } = i18n
const router = useRouter()
const dialog = useDialog()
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

interface Row {
  network: string
  note: string
}

const trusted = ref<TrustedIPList | null>(null)
const rows = ref<Row[]>([])
const ipError = ref<string | null>(null)
const ipBusy = ref(false)

function load(list: TrustedIPList): void {
  trusted.value = list
  rows.value = list.entries.map((e) => ({ network: e.network, note: e.note ?? '' }))
}

async function loadTrusted(): Promise<void> {
  try {
    load(await authApi.trustedIps())
  } catch (e) {
    ipError.value = describe(e)
  }
}

function addRow(network = ''): void {
  rows.value.push({ network, note: '' })
}

function removeRow(index: number): void {
  rows.value.splice(index, 1)
}

const canAdd = computed(() => trusted.value !== null && rows.value.length < trusted.value.max_entries)

function payload(): TrustedIPInput[] {
  return rows.value
    .filter((r) => r.network.trim() !== '')
    .map((r) => ({ network: r.network.trim(), note: r.note.trim() || null }))
}

async function save(confirmLockout = false): Promise<void> {
  ipBusy.value = true
  ipError.value = null
  try {
    load(await authApi.replaceTrustedIps(payload(), confirmLockout))
    message.success(t('trustedIp.saved'))
    if (confirmLockout) {
      // This session is now outside the list; the next request will be refused.
      auth.clear()
      await router.replace({ name: 'login' })
    }
  } catch (e) {
    if (e instanceof ApiError && e.code === 'lockout_confirmation_required') {
      askLockoutConfirmation()
    } else {
      ipError.value = describe(e)
    }
  } finally {
    ipBusy.value = false
  }
}

function askLockoutConfirmation(): void {
  dialog.warning({
    title: t('trustedIp.lockoutTitle'),
    content: t('trustedIp.lockoutBody', { ip: trusted.value?.client_ip ?? t('trustedIp.unknownIp') }),
    positiveText: t('trustedIp.lockoutConfirm'),
    negativeText: t('trustedIp.cancel'),
    onPositiveClick: () => save(true),
  })
}

onMounted(loadTrusted)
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
      v-if="!mustChangePassword && trusted"
      :title="t('trustedIp.title')"
    >
      <n-space vertical>
        <n-text depth="3">
          {{ t('trustedIp.description') }}
        </n-text>
        <n-text>
          {{ t('trustedIp.currentIp', { ip: trusted.client_ip ?? t('trustedIp.unknownIp') }) }}
          · {{ t('trustedIp.limit', { max: trusted.max_entries }) }}
        </n-text>
        <n-alert
          v-if="ipError"
          type="error"
          :show-icon="false"
        >
          {{ ipError }}
        </n-alert>

        <template v-if="!trusted.can_edit">
          <n-alert
            type="info"
            :show-icon="false"
          >
            {{ t('trustedIp.readOnly') }}
          </n-alert>
          <n-text
            v-if="!trusted.entries.length"
            depth="3"
          >
            {{ t('trustedIp.empty') }}
          </n-text>
          <n-space
            v-else
            vertical
            size="small"
          >
            <n-text
              v-for="entry in trusted.entries"
              :key="entry.id"
            >
              <code>{{ entry.network }}</code>
              <span v-if="entry.note"> — {{ entry.note }}</span>
            </n-text>
          </n-space>
        </template>

        <template v-else>
          <n-text
            v-if="!rows.length"
            depth="3"
          >
            {{ t('trustedIp.empty') }}
          </n-text>
          <div
            v-for="(row, index) in rows"
            :key="index"
            class="ip-row"
          >
            <n-input
              v-model:value="row.network"
              :placeholder="t('trustedIp.network')"
              class="ip-network"
            />
            <n-input
              v-model:value="row.note"
              :placeholder="t('trustedIp.note')"
              :maxlength="200"
              class="ip-note"
            />
            <n-button
              quaternary
              @click="removeRow(index)"
            >
              {{ t('trustedIp.remove') }}
            </n-button>
          </div>
          <n-space>
            <n-button
              :disabled="!canAdd"
              @click="addRow()"
            >
              {{ t('trustedIp.add') }}
            </n-button>
            <n-button
              v-if="trusted.client_ip"
              :disabled="!canAdd"
              @click="addRow(trusted.client_ip)"
            >
              {{ t('trustedIp.addCurrent') }}
            </n-button>
            <n-button
              type="primary"
              :loading="ipBusy"
              @click="save()"
            >
              {{ t('trustedIp.save') }}
            </n-button>
          </n-space>
        </template>
      </n-space>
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

.ip-row {
  display: flex;
  gap: 8px;
  align-items: center;
}

.ip-network {
  flex: 0 0 240px;
}

.ip-note {
  flex: 1 1 auto;
}
</style>
