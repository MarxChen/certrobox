<script setup lang="ts">
/**
 * Set a target's device credential. Secret fields are write-only: they start empty every time,
 * are never read back, and the typed values are blanked as soon as the request ends. Fields that
 * are not secret (the token ID) are prefilled from the target (WP-4c).
 */
import { NAlert, NButton, NForm, NModal, NSpace, NText } from 'naive-ui'
import { computed, ref, watch } from 'vue'
import { useI18n } from 'vue-i18n'

import { ApiError } from '@/api/client'
import { targetsApi, type DeviceKind, type Target } from '@/api/targets'
import ActionButton from '@/components/ActionButton.vue'
import DeviceFormFields from '@/components/push/DeviceFormFields.vue'
import {
  clearValues,
  initialValues,
  problems,
  schemaFields,
  toBody,
  type FieldValue,
} from '@/composables/targets'
import { useApiError } from '@/composables/useApiError'

const props = defineProps<{ target: Target; kind: DeviceKind | null }>()
const show = defineModel<boolean>('show', { required: true })
const emit = defineEmits<{ saved: [] }>()

const { t } = useI18n()
const describe = useApiError()

const fields = computed(() => schemaFields(props.kind?.credential))
const values = ref<Record<string, FieldValue>>({})
const tried = ref(false)
const saving = ref(false)
const error = ref<string | null>(null)
const serverFields = ref<string[]>([])
const found = computed(() => (tried.value ? problems(fields.value, values.value) : {}))

watch(show, (open) => {
  // Opening prefills the fields that are not secret (WP-4c, e.g. the token ID) and leaves the
  // secret ones empty; closing blanks whatever was typed.
  if (open) values.value = initialValues(fields.value, props.target.credential_public ?? {})
  else clearValues(values.value)
  tried.value = false
  error.value = null
  serverFields.value = []
})

async function save(): Promise<void> {
  tried.value = true
  error.value = null
  serverFields.value = []
  if (Object.keys(found.value).length > 0) return
  saving.value = true
  const body = toBody(fields.value, values.value)
  try {
    await targetsApi.setCredential(props.target.id, body)
    show.value = false
    emit('saved')
  } catch (e) {
    if (e instanceof ApiError && e.code === 'target_credential_invalid') {
      serverFields.value = [...e.items]
      error.value = t('errors.target_credential_invalid')
    } else {
      error.value = describe(e)
    }
  } finally {
    for (const key of Object.keys(body)) body[key] = null
    saving.value = false
  }
}
</script>

<template>
  <n-modal
    v-model:show="show"
    preset="card"
    :title="t('targets.credential.title')"
    class="form-modal"
  >
    <n-form
      autocomplete="off"
      @submit.prevent="save"
    >
      <n-text
        depth="3"
        class="crx-help intro"
      >
        {{
          target.credential_set
            ? t('targets.credential.replaceIntro')
            : t('targets.credential.intro')
        }}
      </n-text>
      <n-alert
        v-if="error"
        type="error"
        :show-icon="false"
        class="gap"
      >
        {{ error }}
      </n-alert>
      <device-form-fields
        v-model="values"
        :fields="fields"
        :problems="found"
        :server-fields="serverFields"
      />
      <n-space justify="end">
        <action-button @click="show = false">
          {{ t('common.cancel') }}
        </action-button>
        <n-button
          type="primary"
          attr-type="submit"
          :loading="saving"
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

.gap {
  margin-bottom: var(--space-3);
}
</style>
