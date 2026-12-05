<script setup lang="ts">
/**
 * Download a version (M2 WP-7c on the WP-4 API). Public formats need only cert.read. Formats
 * with the private key need cert.key_download on every Site of the certificate, the deployment
 * switch (M2-Q13c), a reason and a recent re-verification: TOTP, or the login password of a
 * local account without TOTP (M2-Q03 C). The PFX password, the code and the login password are
 * used for one send and cleared afterwards, whatever the outcome.
 */
import {
  NAlert,
  NButton,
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

import { authApi } from '@/api/auth'
import {
  KEY_FORMATS,
  PUBLIC_FORMATS,
  certificatesApi,
  type Certificate,
  type CertVersion,
  type DownloadOptions,
  type KeyFormat,
} from '@/api/certificates'
import ActionButton from '@/components/ActionButton.vue'
import { useCertError } from '@/composables/certificateCreate'
import {
  charCount,
  clearSecrets,
  downloadProblems,
  emptyDownloadForm,
  isKeyFormat,
  isReauthRequired,
  keyDownloadBody,
  reauthClock,
  reauthFresh,
  reauthMethod,
  reauthProof,
  type DownloadForm,
  type ReauthMethod,
} from '@/composables/certificateDownload'
import { shortHex } from '@/composables/certificateList'
import { useAuthStore } from '@/stores/auth'

const show = defineModel<boolean>('show', { required: true })
const props = defineProps<{
  certificate: Certificate
  version: CertVersion
  /** Switch and limits; null while unknown (key formats are then not offered). */
  options: DownloadOptions | null
}>()
const emit = defineEmits<{ downloaded: [] }>()

const { t } = useI18n()
const message = useMessage()
const auth = useAuthStore()
const describe = useCertError()

const form = ref<DownloadForm>(emptyDownloadForm())
const submitting = ref(false)
const error = ref<string | null>(null)
// Re-verified recently from this tab: the fields are not asked again (the server decides).
const reauthDone = ref(false)

// Only a convenience: the API checks the permission on every Site of the certificate.
const canKey = computed(() =>
  auth.canChangeCert('cert.key_download', props.certificate.tenant_id, props.certificate.site_ids),
)
const keyEnabled = computed(() => props.options?.private_key_download_enabled === true)
const keyFormat = computed(() => isKeyFormat(form.value.format))
const method = computed<ReauthMethod>(() => (auth.me ? reauthMethod(auth.me) : 'enroll'))
const reauthNeeded = computed<ReauthMethod | null>(() =>
  keyFormat.value && !reauthDone.value ? method.value : null,
)

function checkReauth(): void {
  const minutes = props.options?.reauth_max_age_minutes ?? 0
  reauthDone.value = reauthFresh(reauthClock.get(), Date.now(), minutes)
}

const problems = computed(() =>
  props.options
    ? downloadProblems(form.value, {
        options: props.options,
        chainLength: props.version.chain_length,
        reauth: reauthNeeded.value,
      })
    : keyFormat.value
      ? ['key_download_disabled']
      : [],
)

const reasonLength = computed(() => charCount(form.value.reason.trim()))
const reasonFeedback = computed(() =>
  problems.value.includes('reason_too_long')
    ? t('certs.download.reasonTooLong', { n: props.options?.reason_max_length ?? 0 })
    : t('certs.download.reasonHint'),
)
const pfxFeedback = computed(() =>
  t('certs.download.pfxPasswordHint', {
    min: props.options?.pfx_password_min_length ?? 0,
    max: props.options?.pfx_password_max_length ?? 0,
  }),
)
const algorithmOptions = computed<SelectOption[]>(() =>
  (props.options?.pfx_algorithms ?? ['aes256']).map((a) => ({
    label: t(`certs.download.algorithms.${a}`),
    value: a,
  })),
)

// Immediate: the dialog is mounted already open the first time.
watch(
  show,
  (open) => {
    if (!open) return
    form.value = emptyDownloadForm()
    error.value = null
    checkReauth()
  },
  { immediate: true },
)

watch(
  () => form.value.format,
  () => {
    error.value = null
    checkReauth()
  },
)

async function reverify(): Promise<void> {
  const how = reauthNeeded.value
  if (how !== 'totp' && how !== 'password') return
  await authApi.reauth(reauthProof(how, form.value))
  reauthClock.mark()
  reauthDone.value = true
}

async function sendKey(format: KeyFormat): Promise<string> {
  try {
    return await certificatesApi.downloadKey(
      props.certificate.id,
      props.version.id,
      keyDownloadBody({ ...form.value, format }),
    )
  } catch (e) {
    if (isReauthRequired(e)) {
      // The server no longer counts it (another session, a logout, the clock): ask again.
      reauthClock.clear()
      reauthDone.value = false
    }
    throw e
  }
}

async function submit(): Promise<void> {
  if (problems.value.length > 0 || submitting.value) return
  const format = form.value.format
  submitting.value = true
  error.value = null
  try {
    let name: string
    if (isKeyFormat(format)) {
      await reverify()
      name = await sendKey(format)
    } else {
      name = await certificatesApi.download(props.certificate.id, props.version.id, format)
    }
    message.success(t('certs.download.done', { name }))
    emit('downloaded')
    show.value = false
  } catch (e) {
    error.value = describe(e)
  } finally {
    clearSecrets(form.value)
    submitting.value = false
  }
}
</script>

<template>
  <n-modal
    v-model:show="show"
    preset="card"
    :title="t('certs.download.title', { name: certificate.name, no: version.version_no })"
    :style="{ width: 'min(680px, calc(100vw - 32px))' }"
    :mask-closable="!submitting"
  >
    <n-form @submit.prevent="submit">
      <n-text
        depth="3"
        class="crx-help intro"
      >
        {{ t('certs.download.intro', { fingerprint: shortHex(version.fingerprint_sha256) }) }}
      </n-text>
      <n-radio-group
        v-model:value="form.format"
        name="download-format"
        :disabled="submitting"
        class="formats"
      >
        <div class="group-title">
          {{ t('certs.download.publicGroup') }}
        </div>
        <n-radio
          v-for="f in PUBLIC_FORMATS"
          :key="f"
          :value="f"
          :disabled="f === 'chain' && version.chain_length === 0"
          class="format"
        >
          <span class="format-name">{{ t(`certs.download.formats.${f}`) }}</span>
          <n-text
            depth="3"
            class="crx-help"
          >
            {{
              f === 'chain' && version.chain_length === 0
                ? t('certs.download.noIntermediates')
                : t(`certs.download.formatHelp.${f}`)
            }}
          </n-text>
        </n-radio>
        <template v-if="canKey">
          <div class="group-title">
            {{ t('certs.download.keyGroup') }}
            <n-tag
              v-if="!keyEnabled"
              size="small"
              :bordered="false"
            >
              {{ t('certs.download.disabled') }}
            </n-tag>
          </div>
          <n-radio
            v-for="f in KEY_FORMATS"
            :key="f"
            :value="f"
            :disabled="!keyEnabled"
            class="format"
          >
            <span class="format-name">{{ t(`certs.download.formats.${f}`) }}</span>
            <n-text
              depth="3"
              class="crx-help"
            >
              {{ t(`certs.download.formatHelp.${f}`) }}
            </n-text>
          </n-radio>
        </template>
      </n-radio-group>
      <n-alert
        v-if="canKey && !keyEnabled"
        type="info"
        :show-icon="false"
        class="gap"
      >
        {{ t('certs.download.keyDisabledHint') }}
      </n-alert>

      <template v-if="keyFormat">
        <n-alert
          type="warning"
          :show-icon="false"
          class="gap"
        >
          {{ t('certs.download.keyWarning') }}
        </n-alert>
        <n-form-item
          :feedback="reasonFeedback"
          :validation-status="problems.includes('reason_too_long') ? 'error' : undefined"
        >
          <n-input
            v-model:value="form.reason"
            type="textarea"
            :autosize="{ minRows: 2, maxRows: 5 }"
            :placeholder="t('certs.download.reasonPlaceholder')"
            :disabled="submitting"
          />
          <template #label>
            {{ t('certs.download.reason') }}
            <n-text depth="3">
              {{ t('certs.download.reasonCount', { n: reasonLength, max: options?.reason_max_length ?? 0 }) }}
            </n-text>
          </template>
        </n-form-item>
        <template v-if="form.format === 'pfx'">
          <n-form-item
            :label="t('certs.download.pfxPassword')"
            :feedback="pfxFeedback"
            :validation-status="
              form.pfxPassword && problems.includes('pfx_password_length') ? 'error' : undefined
            "
          >
            <n-input
              v-model:value="form.pfxPassword"
              type="password"
              show-password-on="click"
              :input-props="{ autocomplete: 'new-password' }"
              :disabled="submitting"
            />
          </n-form-item>
          <n-form-item
            :label="t('certs.download.pfxAlgorithm')"
            :feedback="t('certs.download.pfxAlgorithmHint')"
          >
            <n-select
              v-model:value="form.pfxAlgorithm"
              :options="algorithmOptions"
              :disabled="submitting"
            />
          </n-form-item>
        </template>

        <n-form-item
          v-if="reauthNeeded === 'totp'"
          :label="t('certs.download.reauthCode')"
          :feedback="t('certs.download.reauthCodeHint', { n: options?.reauth_max_age_minutes ?? 0 })"
        >
          <n-input
            v-model:value="form.code"
            :maxlength="6"
            :input-props="{ autocomplete: 'one-time-code', inputmode: 'numeric' }"
            :disabled="submitting"
          />
        </n-form-item>
        <n-form-item
          v-else-if="reauthNeeded === 'password'"
          :label="t('certs.download.reauthPassword')"
          :feedback="t('certs.download.reauthPasswordHint', { n: options?.reauth_max_age_minutes ?? 0 })"
        >
          <n-input
            v-model:value="form.password"
            type="password"
            :input-props="{ autocomplete: 'current-password' }"
            :disabled="submitting"
          />
        </n-form-item>
        <n-alert
          v-else-if="reauthNeeded === 'enroll'"
          type="warning"
          :show-icon="false"
          class="gap"
        >
          {{ t('certs.download.reauthEnroll') }}
          <router-link
            :to="{ name: 'totp-setup' }"
            class="crx-link"
          >
            {{ t('certs.download.reauthEnrollLink') }}
          </router-link>
        </n-alert>
        <n-text
          v-else
          depth="3"
          class="crx-help gap block"
        >
          {{ t('certs.download.reauthRecent') }}
        </n-text>
      </template>

      <n-alert
        v-if="error"
        type="error"
        :show-icon="false"
        class="gap"
      >
        {{ error }}
      </n-alert>
      <n-space
        justify="end"
        class="actions"
      >
        <action-button @click="show = false">
          {{ t('common.cancel') }}
        </action-button>
        <n-button
          type="primary"
          attr-type="submit"
          :loading="submitting"
          :disabled="problems.length > 0"
        >
          {{ t('certs.download.submit') }}
        </n-button>
      </n-space>
    </n-form>
  </n-modal>
</template>

<style scoped>
.intro,
.block {
  display: block;
}

.intro {
  margin-bottom: var(--space-3);
}

.formats {
  display: flex;
  flex-direction: column;
  gap: var(--space-2);
  margin-bottom: var(--space-3);
}

.group-title {
  display: flex;
  align-items: center;
  gap: var(--space-2);
  margin-top: var(--space-2);
  font-weight: 600;
}

.format-name {
  margin-right: var(--space-2);
}

.gap {
  margin-bottom: var(--space-3);
}

.actions {
  margin-top: var(--space-4);
}
</style>
