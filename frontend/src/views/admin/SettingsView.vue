<script setup lang="ts">
import {
  NAlert,
  NButton,
  NCard,
  NForm,
  NFormItem,
  NInput,
  NInputNumber,
  NSwitch,
  NText,
  useMessage,
} from 'naive-ui'
import { computed, onMounted, ref } from 'vue'
import { useI18n } from 'vue-i18n'

import {
  PUSH_CLEANUP_DAYS,
  PUSH_RETRY_MINUTES,
  settingsApi,
  type SystemSettings,
} from '@/api/settings'
import PageHeader from '@/components/PageHeader.vue'
import { useApiError } from '@/composables/useApiError'
import { useAuthStore } from '@/stores/auth'

const { t } = useI18n()
const auth = useAuthStore()
const message = useMessage()
const describe = useApiError()

type ScalarSettings = Omit<SystemSettings, 'public_email_domains' | 'inspection_wildcard_subdomains'>

/** Bounds of the wildcard subdomains (backend MAX_WILDCARD_SUBDOMAINS). */
const SUBDOMAINS_MAX = 30

const current = ref<SystemSettings | null>(null)
const form = ref<ScalarSettings | null>(null)
/** Public mail domains, one per line (the server normalizes, de-duplicates and sorts). */
const publicDomainsText = ref('')
/** Wildcard subdomains, one per line (M3 WP-6b; order kept, duplicates dropped). */
const subdomainsText = ref('')
const error = ref<string | null>(null)
const saving = ref(false)

/** The domains as the server will store them, to tell whether the list really changed. */
function normalizedDomains(text: string): string[] {
  const domains = text
    .split(/[\s,]+/)
    .map((d) => d.trim().replace(/^@/, '').replace(/\.$/, '').toLowerCase())
    .filter(Boolean)
  return [...new Set(domains)].sort()
}

/** The subdomain labels as the server will store them: lower case, in order, once each. */
function normalizedLabels(text: string): string[] {
  const labels = text
    .split(/[\s,]+/)
    .map((d) => d.trim().toLowerCase())
    .filter(Boolean)
  return [...new Set(labels)]
}

const subdomainCount = computed(() => normalizedLabels(subdomainsText.value).length)
const subdomainsValid = computed(
  () => subdomainCount.value >= 1 && subdomainCount.value <= SUBDOMAINS_MAX,
)

const changes = computed<Partial<SystemSettings>>(() => {
  if (!current.value || !form.value) return {}
  const out: Partial<SystemSettings> = {}
  for (const key of Object.keys(form.value) as (keyof ScalarSettings)[]) {
    if (form.value[key] !== current.value[key]) Object.assign(out, { [key]: form.value[key] })
  }
  // Lists compare by content, not by reference.
  const domains = normalizedDomains(publicDomainsText.value)
  const before = normalizedDomains(current.value.public_email_domains.join('\n'))
  if (domains.join('\n') !== before.join('\n')) out.public_email_domains = domains
  const labels = normalizedLabels(subdomainsText.value)
  if (labels.join('\n') !== current.value.inspection_wildcard_subdomains.join('\n')) {
    out.inspection_wildcard_subdomains = labels
  }
  return out
})
const dirty = computed(() => Object.keys(changes.value).length > 0)

function apply(next: SystemSettings): void {
  current.value = next
  const {
    public_email_domains: domains,
    inspection_wildcard_subdomains: subdomains,
    ...scalars
  } = next
  form.value = scalars
  publicDomainsText.value = domains.join('\n')
  subdomainsText.value = subdomains.join('\n')
}

async function load(): Promise<void> {
  try {
    apply(await settingsApi.get())
  } catch (e) {
    error.value = describe(e)
  }
}

async function save(): Promise<void> {
  saving.value = true
  error.value = null
  try {
    // Only changed keys are sent, so the audit record lists exactly what changed.
    const idleChanged = 'session_idle_minutes' in changes.value
    apply(await settingsApi.update(changes.value))
    message.success(t('common.saved'))
    // The idle warning follows the limit now in force for the signed-in account.
    if (idleChanged) await auth.refresh()
  } catch (e) {
    error.value = describe(e)
  } finally {
    saving.value = false
  }
}

onMounted(load)
</script>

<template>
  <page-header :title="t('settings.title')" />
  <n-card class="settings">
    <n-alert
      v-if="error"
      type="error"
      :show-icon="false"
      class="gap"
    >
      {{ error }}
    </n-alert>
    <n-form
      v-if="form"
      @submit.prevent="save"
    >
      <n-form-item
        :label="t('settings.trustedIpMax')"
        :show-feedback="false"
        class="field"
      >
        <div class="control">
          <n-input-number
            v-model:value="form.trusted_ip_max_per_user"
            :min="1"
            :max="100"
          />
          <n-text
            depth="3"
            class="crx-help"
          >
            {{ t('settings.trustedIpMaxHint') }}
          </n-text>
        </div>
      </n-form-item>
      <n-form-item
        :label="t('settings.sessionIdle')"
        :show-feedback="false"
        class="field"
      >
        <div class="control">
          <n-input-number
            v-model:value="form.session_idle_minutes"
            :min="1"
            :max="480"
            data-testid="session-idle-minutes"
          />
          <n-text
            depth="3"
            class="crx-help"
          >
            {{ t('settings.sessionIdleHint') }}
          </n-text>
        </div>
      </n-form-item>
      <n-form-item
        :label="t('settings.requireAdminTotp')"
        :show-feedback="false"
        class="field"
      >
        <div class="control">
          <n-switch v-model:value="form.require_admin_totp" />
          <n-text
            depth="3"
            class="crx-help"
          >
            {{ t('settings.requireAdminTotpHint') }}
          </n-text>
        </div>
      </n-form-item>
      <n-form-item
        :label="t('settings.requireAdminTrustedIp')"
        :show-feedback="false"
        class="field"
      >
        <div class="control">
          <n-switch v-model:value="form.require_admin_trusted_ip" />
          <n-text
            depth="3"
            class="crx-help"
          >
            {{ t('settings.requireAdminTrustedIpHint') }}
          </n-text>
        </div>
      </n-form-item>
      <n-form-item
        :label="t('settings.auditReadAccess')"
        :show-feedback="false"
        class="field"
      >
        <div class="control">
          <n-switch v-model:value="form.audit_log_read_access" />
          <n-text
            depth="3"
            class="crx-help"
          >
            {{ t('settings.auditReadAccessHint') }}
          </n-text>
        </div>
      </n-form-item>
      <n-form-item
        :label="t('settings.truststoreAutoUpdate')"
        :show-feedback="false"
        class="field"
      >
        <div class="control">
          <n-switch v-model:value="form.truststore_auto_update" />
          <n-text
            depth="3"
            class="crx-help"
          >
            {{ t('settings.truststoreAutoUpdateHint') }}
          </n-text>
        </div>
      </n-form-item>
      <n-form-item
        :label="t('settings.pushRetryMinutes')"
        :show-feedback="false"
        class="field"
      >
        <div class="control">
          <n-input-number
            v-model:value="form.push_retry_minutes"
            :min="PUSH_RETRY_MINUTES.min"
            :max="PUSH_RETRY_MINUTES.max"
            data-testid="push-retry-minutes"
          />
          <n-text
            depth="3"
            class="crx-help"
          >
            {{ t('settings.pushRetryMinutesHint', PUSH_RETRY_MINUTES) }}
          </n-text>
        </div>
      </n-form-item>
      <n-form-item
        :label="t('settings.pushCleanupDays')"
        :show-feedback="false"
        class="field"
      >
        <div class="control">
          <n-input-number
            v-model:value="form.push_cleanup_days"
            :min="PUSH_CLEANUP_DAYS.min"
            :max="PUSH_CLEANUP_DAYS.max"
            data-testid="push-cleanup-days"
          />
          <n-text
            depth="3"
            class="crx-help"
          >
            {{ t('settings.pushCleanupDaysHint', PUSH_CLEANUP_DAYS) }}
          </n-text>
        </div>
      </n-form-item>
      <n-form-item
        :label="t('settings.publicEmailDomains')"
        :show-feedback="false"
        class="field"
      >
        <div class="control control--wide">
          <n-input
            v-model:value="publicDomainsText"
            type="textarea"
            :autosize="{ minRows: 4, maxRows: 12 }"
            class="crx-mono"
            data-testid="public-email-domains"
            :input-props="{ spellcheck: false, autocapitalize: 'off' }"
          />
          <n-text
            depth="3"
            class="crx-help"
          >
            {{ t('settings.publicEmailDomainsHint') }}
          </n-text>
        </div>
      </n-form-item>
      <n-form-item
        :label="t('settings.wildcardSubdomains')"
        :show-feedback="false"
        class="field"
      >
        <div class="control control--wide">
          <n-input
            v-model:value="subdomainsText"
            type="textarea"
            :autosize="{ minRows: 4, maxRows: 12 }"
            class="crx-mono"
            data-testid="wildcard-subdomains"
            :status="subdomainsValid ? undefined : 'error'"
            :input-props="{ spellcheck: false, autocapitalize: 'off' }"
          />
          <n-text
            depth="3"
            class="crx-help"
          >
            {{ t('settings.wildcardSubdomainsHint', { max: SUBDOMAINS_MAX, n: subdomainCount }) }}
          </n-text>
        </div>
      </n-form-item>
      <n-button
        type="primary"
        attr-type="submit"
        :loading="saving"
        :disabled="
          !dirty ||
            form.trusted_ip_max_per_user === null ||
            form.session_idle_minutes === null ||
            form.push_retry_minutes === null ||
            form.push_cleanup_days === null ||
            !subdomainsValid
        "
      >
        {{ t('common.save') }}
      </n-button>
    </n-form>
  </n-card>
</template>

<style scoped>
.settings {
  max-width: 760px;
}

.field {
  margin-bottom: 20px;
}

.control {
  display: flex;
  flex-direction: column;
  align-items: flex-start;
  gap: 6px;
}

.control--wide {
  align-items: stretch;
  width: 100%;
  max-width: 420px;
}

.gap {
  margin-bottom: var(--space-3);
}
</style>
