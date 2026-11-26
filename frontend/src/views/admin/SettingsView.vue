<script setup lang="ts">
import {
  NAlert,
  NButton,
  NCard,
  NForm,
  NFormItem,
  NInputNumber,
  NSwitch,
  NText,
  useMessage,
} from 'naive-ui'
import { computed, onMounted, ref } from 'vue'
import { useI18n } from 'vue-i18n'

import { settingsApi, type SystemSettings } from '@/api/settings'
import { useApiError } from '@/composables/useApiError'

const { t } = useI18n()
const message = useMessage()
const describe = useApiError()

const current = ref<SystemSettings | null>(null)
const form = ref<SystemSettings | null>(null)
const error = ref<string | null>(null)
const saving = ref(false)

const changes = computed<Partial<SystemSettings>>(() => {
  if (!current.value || !form.value) return {}
  const out: Partial<SystemSettings> = {}
  for (const key of Object.keys(form.value) as (keyof SystemSettings)[]) {
    if (form.value[key] !== current.value[key]) Object.assign(out, { [key]: form.value[key] })
  }
  return out
})
const dirty = computed(() => Object.keys(changes.value).length > 0)

function apply(next: SystemSettings): void {
  current.value = next
  form.value = { ...next }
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
    apply(await settingsApi.update(changes.value))
    message.success(t('common.saved'))
  } catch (e) {
    error.value = describe(e)
  } finally {
    saving.value = false
  }
}

onMounted(load)
</script>

<template>
  <n-card
    :title="t('settings.title')"
    class="settings"
  >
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
      <n-button
        type="primary"
        attr-type="submit"
        :loading="saving"
        :disabled="!dirty || form.trusted_ip_max_per_user === null"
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

.gap {
  margin-bottom: 12px;
}
</style>
