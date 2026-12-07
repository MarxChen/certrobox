<script setup lang="ts">
/**
 * Create or edit a replacement policy (M3 WP-6b on the WP-5 API). Certificates are pasted or
 * loaded from PEM files, several per field; the API checks each one and names the field and
 * position of a refused certificate, shown under that field. Saved certificates are listed
 * with their subject and fingerprint.
 */
import {
  NAlert,
  NButton,
  NDatePicker,
  NForm,
  NFormItem,
  NInput,
  NModal,
  NSelect,
  NSpace,
  NSwitch,
  NText,
  type SelectOption,
} from 'naive-ui'
import { computed, ref, watch } from 'vue'
import { useI18n } from 'vue-i18n'

import {
  replacementPoliciesApi,
  type PolicyCert,
  type ReplacementPolicy,
} from '@/api/replacementPolicies'
import ActionButton from '@/components/ActionButton.vue'
import { colonHex } from '@/composables/certificateList'
import { commonName } from '@/composables/inspections'
import {
  CERT_FIELDS,
  certFieldError,
  createBody,
  emptyForm,
  formFrom,
  formReady,
  updateBody,
  type CertField,
  type CertFieldError,
  type PolicyForm,
} from '@/composables/replacementPolicies'
import { useApiError } from '@/composables/useApiError'

/** The select value standing for "no tenant" (a platform policy). */
const PLATFORM = '__platform__'
/** A PEM file is a few kilobytes; anything far larger is not one. */
const PEM_FILE_MAX = 256 * 1024

const show = defineModel<boolean>('show', { required: true })
const props = defineProps<{
  /** null: a new policy. */
  policy: ReplacementPolicy | null
  /** Tenants the caller may create policies for. */
  tenants: readonly { id: string; name: string }[]
  /** policy.manage with platform scope: may create platform policies. */
  platform: boolean
}>()
const emit = defineEmits<{ saved: [ReplacementPolicy] }>()

const { t } = useI18n()
const describe = useApiError()

const form = ref<PolicyForm>(emptyForm())
const tenantChoice = ref<string | null>(null)
const saving = ref(false)
const error = ref<string | null>(null)
const fieldError = ref<CertFieldError | null>(null)

const creating = computed(() => props.policy === null)
const chooseTenant = computed(() => creating.value && (props.platform || props.tenants.length > 1))
const tenantOptions = computed<SelectOption[]>(() => [
  ...(props.platform ? [{ label: t('replacementPolicies.platform'), value: PLATFORM }] : []),
  ...props.tenants.map((x) => ({ label: x.name, value: x.id })),
])
const ready = computed(
  () => !saving.value && formReady(form.value) && (!chooseTenant.value || tenantChoice.value !== null),
)

watch(
  show,
  (open) => {
    if (!open) return
    form.value = props.policy ? formFrom(props.policy) : emptyForm()
    tenantChoice.value = null
    error.value = null
    fieldError.value = null
  },
  { immediate: true },
)

function saved(field: CertField): PolicyCert[] {
  const p = props.policy
  if (!p) return []
  return field === 'expected_chain' ? (p.expected_chain ?? []) : p[field]
}

function feedback(field: CertField): string {
  const e = fieldError.value
  if (e && e.field === field) {
    return t('replacementPolicies.certError', { n: e.index + 1, reason: t(`errors.${e.code}`) })
  }
  return t(`replacementPolicies.hints.${field}`)
}

async function load(field: CertField, event: Event): Promise<void> {
  const input = event.target as HTMLInputElement
  const picked = [...(input.files ?? [])]
  input.value = ''
  const texts: string[] = []
  for (const file of picked) {
    if (file.size > PEM_FILE_MAX) {
      error.value = t('replacementPolicies.fileTooLarge', { name: file.name })
      return
    }
    texts.push((await file.text()).trim())
  }
  const current = form.value[field].trim()
  form.value[field] = [current, ...texts].filter(Boolean).join('\n')
}

async function submit(): Promise<void> {
  if (!ready.value) return
  saving.value = true
  error.value = null
  fieldError.value = null
  try {
    const tenantId =
      tenantChoice.value === null || tenantChoice.value === PLATFORM ? null : tenantChoice.value
    const result = props.policy
      ? await replacementPoliciesApi.update(props.policy.id, updateBody(form.value))
      : await replacementPoliciesApi.create(createBody(form.value, tenantId))
    emit('saved', result)
    show.value = false
  } catch (e) {
    fieldError.value = certFieldError(e)
    error.value = fieldError.value ? null : describe(e)
  } finally {
    saving.value = false
  }
}
</script>

<template>
  <n-modal
    v-model:show="show"
    preset="card"
    :title="creating ? t('replacementPolicies.createTitle') : t('replacementPolicies.editTitle')"
    :style="{ width: 'min(760px, calc(100vw - 32px))' }"
    :mask-closable="!saving"
  >
    <n-form @submit.prevent="submit">
      <n-text
        depth="3"
        class="crx-help intro"
      >
        {{ t('replacementPolicies.intro') }}
      </n-text>
      <n-form-item
        v-if="chooseTenant"
        :label="t('replacementPolicies.level')"
        required
      >
        <n-select
          v-model:value="tenantChoice"
          :options="tenantOptions"
          :placeholder="t('replacementPolicies.levelPlaceholder')"
        />
      </n-form-item>
      <n-form-item
        :label="t('replacementPolicies.name')"
        required
      >
        <n-input
          v-model:value="form.name"
          :maxlength="200"
        />
      </n-form-item>
      <n-form-item :label="t('replacementPolicies.description')">
        <n-input
          v-model:value="form.description"
          type="textarea"
          :autosize="{ minRows: 1, maxRows: 4 }"
          :maxlength="2000"
        />
      </n-form-item>
      <n-form-item :label="t('replacementPolicies.enabled')">
        <n-switch v-model:value="form.enabled" />
      </n-form-item>
      <n-form-item
        v-for="field in CERT_FIELDS"
        :key="field"
        :label="t(`replacementPolicies.fields.${field}`)"
        :required="field === 'new_intermediates'"
        :feedback="feedback(field)"
        :validation-status="fieldError?.field === field ? 'error' : undefined"
      >
        <div class="cert-field">
          <ul
            v-if="saved(field).length"
            class="saved"
          >
            <li
              v-for="c in saved(field)"
              :key="c.sha256"
            >
              <span>{{ commonName(c.subject) }}</span>
              <span class="crx-mono crx-muted">{{ colonHex(c.sha256).slice(0, 23) }}…</span>
            </li>
          </ul>
          <n-input
            v-model:value="form[field]"
            type="textarea"
            class="crx-mono"
            :placeholder="t('replacementPolicies.pemPlaceholder')"
            :autosize="{ minRows: 3, maxRows: 8 }"
            :input-props="{ 'aria-label': t(`replacementPolicies.fields.${field}`), spellcheck: false }"
          />
          <label class="load">
            <input
              type="file"
              accept=".pem,.crt,.cer,.txt"
              multiple
              @change="load(field, $event)"
            >
            <span>{{ t('replacementPolicies.loadFile') }}</span>
          </label>
        </div>
      </n-form-item>
      <n-form-item
        :label="t('replacementPolicies.issuedAfter')"
        :feedback="t('replacementPolicies.hints.issued_after')"
      >
        <n-date-picker
          v-model:value="form.issued_after"
          type="datetime"
          clearable
        />
      </n-form-item>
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
          :loading="saving"
          :disabled="!ready"
        >
          {{ t('common.save') }}
        </n-button>
      </n-space>
    </n-form>
  </n-modal>
</template>

<style scoped>
.intro {
  display: block;
  margin-bottom: var(--space-3);
}

.cert-field {
  display: flex;
  flex-direction: column;
  gap: var(--space-2);
  width: 100%;
}

.saved {
  margin: 0;
  padding-left: var(--space-5);
}

.saved li {
  display: flex;
  flex-wrap: wrap;
  gap: var(--space-2);
}

.load {
  align-self: flex-start;
  color: var(--accent);
  cursor: pointer;
  font-size: var(--type-label-size);
}

.load input {
  position: absolute;
  width: 1px;
  height: 1px;
  opacity: 0;
}

.load:focus-within span {
  outline: 2px solid var(--accent);
  outline-offset: 2px;
}

.gap {
  margin-top: var(--space-3);
}

.actions {
  margin-top: var(--space-4);
}
</style>
