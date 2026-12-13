<script setup lang="ts">
/**
 * Sign-in page.
 *
 * - No enabled external source (GET /api/auth/options): one step, username + password.
 * - Otherwise identifier first: the identifier decides (POST /api/auth/discover) between the
 *   password field and an external source; "use a password instead" always stays available
 *   (system administrators keep local sign-in).
 * - /login/sso: an SSO callback's one-time ticket (URL fragment) completes the sign-in; a TOTP
 *   step may follow when the source also asks for local TOTP.
 */
import { Lock, User } from '@vicons/tabler'
import {
  NAlert,
  NButton,
  NCard,
  NForm,
  NFormItem,
  NIcon,
  NInput,
  NRadio,
  NRadioGroup,
  NSpin,
  NText,
  type InputInst,
} from 'naive-ui'
import { computed, nextTick, onMounted, ref, watch } from 'vue'
import { useI18n } from 'vue-i18n'
import { useRoute, useRouter, type RouteLocationRaw } from 'vue-router'

import { authApi, ssoStartUrl, type Discovered, type IdpChoice, type LoginResponse } from '@/api/auth'
import ActionButton from '@/components/ActionButton.vue'
import BrandMark from '@/components/BrandMark.vue'
import ThemeSwitcher from '@/components/ThemeSwitcher.vue'
import { useApiError } from '@/composables/useApiError'
import { isChunkLoadError, pendingStepRoute } from '@/router/navigation'
import { useAuthStore } from '@/stores/auth'

type Step = 'loading' | 'single' | 'identify' | 'sso' | 'password' | 'totp' | 'completing'

/** SSO error codes shown as such on return; anything else is the generic "login failed". */
const VISIBLE_SSO_ERRORS = new Set(['sso_idp_timeout', 'sso_idp_unreachable', 'sso_idp_error'])

const { t } = useI18n()
const route = useRoute()
const router = useRouter()
const auth = useAuthStore()
const describe = useApiError()

const step = ref<Step>('loading')
const identifier = ref('')
const password = ref('')
const code = ref('')
const challengeToken = ref<string | null>(null)
/** The sources offered for this account (one, or the customer's several to choose from). */
const sources = ref<IdpChoice[]>([])
const chosenId = ref<string | null>(null)
const ssoRedirect = ref<string | null>(null)
const error = ref<string | null>(null)
const busy = ref(false)
/** Identifier first (an external source is enabled) rather than the single-step form. */
const identifierFirst = ref(false)

// The cursor starts in the field the current step needs.
// (The native autofocus attribute is ignored for fields inserted after page load.)
const identifierInput = ref<InputInst | null>(null)
const passwordInput = ref<InputInst | null>(null)
const codeInput = ref<InputInst | null>(null)

watch(step, async (value) => {
  await nextTick()
  if (value === 'totp') codeInput.value?.focus()
  else if (value === 'password') passwordInput.value?.focus()
  else if (value === 'single' || value === 'identify') identifierInput.value?.focus()
})

/** Sent here because the session timed out (idle or absolute limit); an error replaces it. */
const notice = computed(() =>
  route.query.reason === 'session_expired' && !error.value ? t('login.sessionExpired') : null,
)

const cardTitle = computed(() => (step.value === 'totp' ? t('login.totpTitle') : t('login.title')))

/** Only same-origin paths are accepted as a post-login target (no open redirect). */
function safePath(value: unknown): string | null {
  return typeof value === 'string' && value.startsWith('/') && !value.startsWith('//')
    ? value
    : null
}

function redirectTarget(): string {
  return safePath(ssoRedirect.value) ?? safePath(route.query.redirect) ?? '/'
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

async function afterPrimary(result: LoginResponse): Promise<void> {
  if (result.status === 'totp_required' && result.challenge_token) {
    challengeToken.value = result.challenge_token
    step.value = 'totp'
  } else {
    await finish()
  }
}

function ssoErrorFromQuery(): string | null {
  const value = route.query.sso_error
  if (typeof value !== 'string' || !value) return null
  return VISIBLE_SSO_ERRORS.has(value) ? t(`errors.${value}`) : t('errors.login_failed')
}

async function completeSso(): Promise<void> {
  step.value = 'completing'
  const ticket = new URLSearchParams(route.hash.replace(/^#/, '')).get('ticket')
  // The ticket is single-use; keep it out of the address bar and the history either way.
  await router.replace({ name: 'login-sso' })
  if (!ticket) {
    error.value = t('login.ticketMissing')
    await startOver()
    return
  }
  try {
    const result = await authApi.ssoComplete(ticket)
    ssoRedirect.value = result.redirect ?? null
    await afterPrimary(result)
  } catch (e) {
    error.value = describe(e)
    await startOver()
  }
}

/** The first step: single form, or identifier first when an external source is enabled. */
async function startOver(): Promise<void> {
  try {
    identifierFirst.value = (await authApi.options()).sso_enabled
  } catch {
    identifierFirst.value = false
  }
  step.value = identifierFirst.value ? 'identify' : 'single'
}

onMounted(async () => {
  if (route.name === 'login-sso') {
    await completeSso()
    return
  }
  error.value = ssoErrorFromQuery()
  await startOver()
})

function sourcesOf(found: Discovered): IdpChoice[] {
  if (found.next === 'sso') {
    return [{ idp_id: found.idp_id, idp_name: found.idp_name, idp_type: found.idp_type }]
  }
  return found.next === 'sso_choice' ? found.idps : []
}

async function submitIdentifier(): Promise<void> {
  const value = identifier.value.trim()
  if (!value) return
  busy.value = true
  error.value = null
  try {
    const found = await authApi.discover(value)
    const offered = sourcesOf(found)
    if (offered.length) {
      sources.value = offered
      chosenId.value = offered[0]?.idp_id ?? null
      step.value = 'sso'
    } else {
      step.value = 'password'
    }
  } catch (e) {
    error.value = describe(e)
  } finally {
    busy.value = false
  }
}

function goToSource(): void {
  if (!chosenId.value) return
  const hint = identifier.value.includes('@') ? identifier.value.trim() : null
  window.location.assign(ssoStartUrl(chosenId.value, hint, redirectTarget()))
}

function usePassword(): void {
  error.value = null
  step.value = 'password'
}

async function submitPassword(): Promise<void> {
  if (!identifier.value || !password.value) return
  busy.value = true
  error.value = null
  try {
    const result = await authApi.login(identifier.value.trim(), password.value)
    password.value = ''
    await afterPrimary(result)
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
    // The challenge may be spent or expired; start over.
    error.value = describe(e)
    challengeToken.value = null
    step.value = identifierFirst.value ? 'identify' : 'single'
  } finally {
    code.value = ''
    busy.value = false
  }
}

function changeAccount(): void {
  challengeToken.value = null
  sources.value = []
  chosenId.value = null
  password.value = ''
  code.value = ''
  error.value = null
  step.value = identifierFirst.value ? 'identify' : 'single'
}
</script>

<template>
  <div class="login-page">
    <div class="login-theme">
      <theme-switcher />
    </div>
    <n-card class="login-card">
      <brand-mark
        size="login"
        class="login-brand"
      />
      <h1 class="login-title">
        {{ cardTitle }}
      </h1>
      <n-alert
        v-if="error"
        type="error"
        :show-icon="false"
        class="login-error"
        data-testid="login-error"
      >
        {{ error }}
      </n-alert>
      <n-alert
        v-if="notice"
        type="info"
        :show-icon="false"
        class="login-error"
        data-testid="login-notice"
      >
        {{ notice }}
      </n-alert>

      <div
        v-if="step === 'loading' || step === 'completing'"
        class="login-wait"
      >
        <n-spin size="small" />
        <n-text
          v-if="step === 'completing'"
          depth="3"
        >
          {{ t('login.completing') }}
        </n-text>
      </div>

      <!-- No external source: username and password together. -->
      <n-form
        v-else-if="step === 'single'"
        data-testid="login-single"
        @submit.prevent="submitPassword"
      >
        <n-form-item :label="t('login.username')">
          <n-input
            ref="identifierInput"
            v-model:value="identifier"
            autocomplete="username"
            :input-props="{ autocapitalize: 'off', spellcheck: false }"
          >
            <template #prefix>
              <n-icon
                :component="User"
                aria-hidden="true"
              />
            </template>
          </n-input>
        </n-form-item>
        <n-form-item :label="t('login.password')">
          <n-input
            v-model:value="password"
            type="password"
            show-password-on="click"
            autocomplete="current-password"
          >
            <template #prefix>
              <n-icon
                :component="Lock"
                aria-hidden="true"
              />
            </template>
          </n-input>
        </n-form-item>
        <n-button
          type="primary"
          attr-type="submit"
          block
          :loading="busy"
          :disabled="!identifier || !password"
        >
          {{ t('login.submit') }}
        </n-button>
      </n-form>

      <!-- Identifier first. -->
      <n-form
        v-else-if="step === 'identify'"
        data-testid="login-identify"
        @submit.prevent="submitIdentifier"
      >
        <n-form-item :label="t('login.identifier')">
          <n-input
            ref="identifierInput"
            v-model:value="identifier"
            autocomplete="username"
            :input-props="{ autocapitalize: 'off', spellcheck: false }"
          >
            <template #prefix>
              <n-icon
                :component="User"
                aria-hidden="true"
              />
            </template>
          </n-input>
        </n-form-item>
        <n-button
          type="primary"
          attr-type="submit"
          block
          :loading="busy"
          :disabled="!identifier.trim()"
        >
          {{ t('login.next') }}
        </n-button>
      </n-form>

      <div
        v-else-if="step === 'sso'"
        data-testid="login-sso-choice"
      >
        <p class="login-account crx-mono">
          {{ identifier }}
        </p>
        <n-text v-if="sources.length === 1">
          {{ t('login.ssoWith', { name: sources[0]?.idp_name ?? '' }) }}
        </n-text>
        <!-- Several sources of the account's own customer: pick one. -->
        <template v-else>
          <n-text>{{ t('login.ssoChoose') }}</n-text>
          <n-radio-group
            v-model:value="chosenId"
            name="sso-source"
            class="login-sources"
            data-testid="sso-sources"
          >
            <n-radio
              v-for="choice in sources"
              :key="choice.idp_id"
              :value="choice.idp_id"
              :label="choice.idp_name"
            />
          </n-radio-group>
        </template>
        <div class="login-actions">
          <n-button
            type="primary"
            block
            data-testid="sso-continue"
            :disabled="!chosenId"
            @click="goToSource"
          >
            {{ t('login.ssoContinue') }}
          </n-button>
          <div class="login-secondary">
            <action-button
              block
              data-testid="use-password"
              @click="usePassword"
            >
              {{ t('login.usePassword') }}
            </action-button>
            <action-button
              block
              data-testid="change-account"
              @click="changeAccount"
            >
              {{ t('login.changeAccount') }}
            </action-button>
          </div>
        </div>
      </div>

      <n-form
        v-else-if="step === 'password'"
        data-testid="login-password"
        @submit.prevent="submitPassword"
      >
        <p class="login-account crx-mono">
          {{ identifier }}
        </p>
        <n-form-item :label="t('login.password')">
          <n-input
            ref="passwordInput"
            v-model:value="password"
            type="password"
            show-password-on="click"
            autocomplete="current-password"
          >
            <template #prefix>
              <n-icon
                :component="Lock"
                aria-hidden="true"
              />
            </template>
          </n-input>
        </n-form-item>
        <div class="login-stack">
          <n-button
            type="primary"
            attr-type="submit"
            block
            :loading="busy"
            :disabled="!password"
          >
            {{ t('login.submit') }}
          </n-button>
          <action-button
            block
            data-testid="change-account"
            @click="changeAccount"
          >
            {{ t('login.changeAccount') }}
          </action-button>
        </div>
      </n-form>

      <n-form
        v-else-if="step === 'totp'"
        data-testid="login-totp"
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
        <div class="login-stack">
          <n-button
            type="primary"
            attr-type="submit"
            block
            :loading="busy"
            :disabled="code.length !== 6"
          >
            {{ t('login.verify') }}
          </n-button>
          <action-button
            block
            @click="changeAccount"
          >
            {{ t('login.back') }}
          </action-button>
        </div>
      </n-form>
    </n-card>
  </div>
</template>

<style scoped>
/*
 * DS v2 login: one centered card on the page background with a soft brand-colored glow behind
 * it (the only place the brand colors appear outside the logo). The flow is unchanged.
 */
.login-page {
  /*
   * The card sits near the top, not in the vertical middle (owner's request 2026-12-13):
   * on tall windows a centred card leaves the form far below the eye line.
   */
  --login-top: clamp(var(--space-6), 10vh, 120px);

  position: relative;
  display: flex;
  flex-direction: column;
  align-items: center;
  justify-content: flex-start;
  box-sizing: border-box;
  /* No top bar here: the page itself fills the window (layout.spec.ts). */
  min-height: 100vh;
  min-height: 100dvh;
  padding: var(--login-top) var(--space-4) var(--space-6);
  background:
    radial-gradient(
      /* The glow follows the card: its centre is about the card's middle. */
      560px circle at 50% calc(var(--login-top) + 260px),
      color-mix(in srgb, var(--brand-violet) 16%, transparent),
      color-mix(in srgb, var(--brand-pink) 6%, transparent) 55%,
      transparent 80%
    ),
    var(--bg-000);
}

.login-theme {
  position: absolute;
  top: var(--space-4);
  right: var(--space-4);
}

.login-card {
  width: 100%;
  max-width: 420px;
  border-radius: var(--radius-xl);
}

.login-card :deep(.n-card__content) {
  padding: var(--space-6) var(--space-5) var(--space-5);
}

.login-brand {
  display: flex;
  margin-bottom: var(--space-4);
}

.login-title {
  margin: 0 0 var(--space-4);
  font-size: var(--type-subtitle-size);
  line-height: var(--type-subtitle-line);
  font-weight: var(--type-subtitle-weight);
  color: var(--ink);
  text-align: center;
}

.login-error {
  margin-bottom: var(--space-4);
}

.login-wait {
  display: flex;
  align-items: center;
  justify-content: center;
  gap: var(--space-3);
  min-height: 96px;
}

.login-account {
  margin: 0 0 var(--space-3);
  overflow-wrap: anywhere;
}

.login-actions {
  margin-top: var(--space-4);
}

.login-sources {
  display: flex;
  flex-direction: column;
  gap: var(--space-2);
  margin-top: var(--space-3);
}

/* A primary button with its outlined secondary button(s) below, space-3 apart. */
.login-stack {
  display: flex;
  flex-direction: column;
  gap: var(--space-3);
}

/* SSO step: the two secondary buttons side by side under the primary one. */
.login-secondary {
  display: grid;
  grid-template-columns: 1fr 1fr;
  gap: var(--space-3);
  margin-top: var(--space-3);
}

@media (max-width: 640px) {
  .login-secondary {
    grid-template-columns: 1fr;
  }
}

.code-item {
  margin-top: var(--space-3);
}
</style>
