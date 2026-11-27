<script setup lang="ts">
import {
  NAlert,
  NButton,
  NCard,
  NForm,
  NFormItem,
  NInput,
  NSpace,
  NText,
  type InputInst,
} from 'naive-ui'
import { nextTick, onMounted, ref, watch } from 'vue'
import { useI18n } from 'vue-i18n'
import { useRoute, useRouter, type RouteLocationRaw } from 'vue-router'

import { authApi } from '@/api/auth'
import BrandMark from '@/components/BrandMark.vue'
import ThemeSwitcher from '@/components/ThemeSwitcher.vue'
import { useApiError } from '@/composables/useApiError'
import { isChunkLoadError, pendingStepRoute } from '@/router/navigation'
import { useAuthStore } from '@/stores/auth'

const { t } = useI18n()
const route = useRoute()
const router = useRouter()
const auth = useAuthStore()
const describe = useApiError()

const username = ref('')
const password = ref('')
const code = ref('')
const challengeToken = ref<string | null>(null)
const error = ref<string | null>(null)
const busy = ref(false)

// The cursor starts in the field the current step needs: username, then the TOTP code.
// (The native autofocus attribute is ignored for fields inserted after page load.)
const usernameInput = ref<InputInst | null>(null)
const codeInput = ref<InputInst | null>(null)

onMounted(() => usernameInput.value?.focus())
watch(challengeToken, async (token) => {
  await nextTick()
  if (token) codeInput.value?.focus()
  else usernameInput.value?.focus()
})

/** Only same-origin paths are accepted as a post-login target (no open redirect). */
function redirectTarget(): string {
  const value = route.query.redirect
  return typeof value === 'string' && value.startsWith('/') && !value.startsWith('//') ? value : '/'
}

/**
 * Signed in: go to the pending step of a restricted session (password change first, then TOTP
 * enrolment), or else to the redirect target.
 */
async function finish(): Promise<void> {
  const me = await auth.refresh()
  const pending = me ? pendingStepRoute(me) : null
  const target: RouteLocationRaw = pending ? { name: pending } : redirectTarget()
  try {
    await router.replace(target)
  } catch (error) {
    // The sign-in worked; only the next page's code failed to load (typically a tab left open
    // across a deployment). A full page load fetches the current build.
    if (!isChunkLoadError(error)) throw error
    window.location.assign(router.resolve(target).fullPath)
  }
}

async function submitPassword(): Promise<void> {
  if (!username.value || !password.value) return
  busy.value = true
  error.value = null
  try {
    const result = await authApi.login(username.value, password.value)
    password.value = ''
    if (result.status === 'totp_required' && result.challenge_token) {
      challengeToken.value = result.challenge_token
    } else {
      await finish()
    }
  } catch (e) {
    error.value = describe(e)
  } finally {
    busy.value = false
  }
}

async function submitCode(): Promise<void> {
  if (!challengeToken.value || code.value.length !== 6) return
  busy.value = true
  error.value = null
  try {
    await authApi.loginTotp(challengeToken.value, code.value)
    await finish()
  } catch (e) {
    // The challenge may be spent or expired; start over from the password step.
    error.value = describe(e)
    challengeToken.value = null
  } finally {
    code.value = ''
    busy.value = false
  }
}

function back(): void {
  challengeToken.value = null
  code.value = ''
  error.value = null
}
</script>

<template>
  <div class="login-page">
    <div class="login-theme">
      <theme-switcher />
    </div>
    <brand-mark
      size="login"
      class="login-brand"
    />
    <n-card
      class="login-card"
      :title="challengeToken ? t('login.totpTitle') : t('login.title')"
    >
      <n-alert
        v-if="error"
        type="error"
        :show-icon="false"
        class="login-error"
      >
        {{ error }}
      </n-alert>

      <n-form
        v-if="!challengeToken"
        @submit.prevent="submitPassword"
      >
        <n-form-item :label="t('login.username')">
          <n-input
            ref="usernameInput"
            v-model:value="username"
            autocomplete="username"
            :input-props="{ autocapitalize: 'off', spellcheck: false }"
          />
        </n-form-item>
        <n-form-item :label="t('login.password')">
          <n-input
            v-model:value="password"
            type="password"
            show-password-on="click"
            autocomplete="current-password"
          />
        </n-form-item>
        <n-button
          type="primary"
          attr-type="submit"
          block
          :loading="busy"
          :disabled="!username || !password"
        >
          {{ t('login.submit') }}
        </n-button>
      </n-form>

      <n-form
        v-else
        @submit.prevent="submitCode"
      >
        <n-text
          depth="3"
          class="crx-help"
        >
          {{ t('login.totpHint') }}
        </n-text>
        <n-form-item
          :label="t('login.code')"
          class="code-item"
        >
          <n-input
            ref="codeInput"
            v-model:value="code"
            :maxlength="6"
            autocomplete="one-time-code"
            :input-props="{ inputmode: 'numeric', pattern: '[0-9]*' }"
          />
        </n-form-item>
        <n-space vertical>
          <n-button
            type="primary"
            attr-type="submit"
            block
            :loading="busy"
            :disabled="code.length !== 6"
          >
            {{ t('login.verify') }}
          </n-button>
          <n-button
            text
            block
            @click="back"
          >
            {{ t('login.back') }}
          </n-button>
        </n-space>
      </n-form>
    </n-card>
  </div>
</template>

<style scoped>
.login-page {
  position: relative;
  display: flex;
  flex-direction: column;
  align-items: center;
  gap: var(--space-6);
  box-sizing: border-box;
  min-height: 100%;
  padding: 8vh var(--space-4) var(--space-6);
}

.login-theme {
  position: absolute;
  top: var(--space-4);
  right: var(--space-4);
}

.login-card {
  width: 100%;
  max-width: 380px;
}

.login-error {
  margin-bottom: 16px;
}

.code-item {
  margin-top: 12px;
}
</style>
