<script setup lang="ts">
import {
  NAlert,
  NButton,
  NCard,
  NForm,
  NFormItem,
  NInput,
  NSpace,
  NSpin,
  NText,
  useMessage,
} from 'naive-ui'
import QRCode from 'qrcode'
import { computed, onMounted, ref } from 'vue'
import { useI18n } from 'vue-i18n'
import { useRouter } from 'vue-router'

import { authApi } from '@/api/auth'
import { useApiError } from '@/composables/useApiError'
import { useAuthStore } from '@/stores/auth'

const { t } = useI18n()
const router = useRouter()
const message = useMessage()
const auth = useAuthStore()
const describe = useApiError()

const secret = ref<string | null>(null)
const qrDataUrl = ref<string | null>(null)
const code = ref('')
const error = ref<string | null>(null)
const busy = ref(false)

const required = computed(() => auth.restriction === 'totp_enrollment_required')
const alreadyEnabled = computed(() => auth.me?.totp_enabled ?? false)

onMounted(async () => {
  if (alreadyEnabled.value) return
  try {
    const setup = await authApi.totpSetup()
    secret.value = setup.secret
    // Rendered locally; the secret never leaves the browser for a QR service.
    qrDataUrl.value = await QRCode.toDataURL(setup.otpauth_uri, { margin: 1, width: 220 })
  } catch (e) {
    error.value = describe(e)
  }
})

async function confirm(): Promise<void> {
  if (code.value.length !== 6) return
  busy.value = true
  error.value = null
  // Read before refreshing: the restriction is lifted once TOTP is on.
  const wasRequired = required.value
  try {
    await authApi.totpConfirm(code.value)
    secret.value = null
    message.success(t('totp.done'))
    await auth.refresh()
    await router.replace({ name: wasRequired ? 'home' : 'account' })
  } catch (e) {
    error.value = describe(e)
  } finally {
    code.value = ''
    busy.value = false
  }
}
</script>

<template>
  <n-card
    :title="t('totp.title')"
    class="totp-card"
  >
    <n-space vertical>
      <n-alert
        v-if="required"
        type="warning"
      >
        {{ t('totp.requiredNotice') }}
      </n-alert>
      <n-alert
        v-if="error"
        type="error"
        :show-icon="false"
      >
        {{ error }}
      </n-alert>

      <n-text v-if="alreadyEnabled">
        {{ t('totp.alreadyEnabled') }}
      </n-text>

      <template v-else>
        <n-text>{{ t('totp.step1') }}</n-text>
        <div class="qr">
          <img
            v-if="qrDataUrl"
            :src="qrDataUrl"
            alt="TOTP QR code"
            width="220"
            height="220"
          >
          <n-spin v-else-if="!error" />
        </div>
        <template v-if="secret">
          <n-text
            depth="3"
            class="crx-help"
          >
            {{ t('totp.manual') }}
          </n-text>
          <code class="secret">{{ secret }}</code>
        </template>

        <n-text>{{ t('totp.step2') }}</n-text>
        <n-form @submit.prevent="confirm">
          <n-form-item :label="t('login.code')">
            <n-input
              v-model:value="code"
              :maxlength="6"
              autocomplete="one-time-code"
              :input-props="{ inputmode: 'numeric', pattern: '[0-9]*' }"
            />
          </n-form-item>
          <n-button
            type="primary"
            attr-type="submit"
            :loading="busy"
            :disabled="code.length !== 6 || !secret"
          >
            {{ t('totp.confirm') }}
          </n-button>
        </n-form>
      </template>
    </n-space>
  </n-card>
</template>

<style scoped>
.totp-card {
  max-width: 560px;
}

.qr {
  display: flex;
  min-height: 220px;
  align-items: center;
}

.secret {
  font-family: var(--font-mono);
  font-variant-numeric: tabular-nums;
  letter-spacing: 0.08em;
  word-break: break-all;
  user-select: all;
}
</style>
