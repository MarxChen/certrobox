<script setup lang="ts">
/**
 * Create or edit a binding: one certificate on one service of a target, with its SSL Check
 * address (where the service presents the certificate; checked before and after a push). Only certificates of the target's tenant that are shared by
 * the whole tenant or linked to the target's Site are offered (W2-b; the API checks again).
 */
import { NAlert, NButton, NForm, NFormItem, NInput, NModal, NSelect, NSpace } from 'naive-ui'
import { computed, ref, watch } from 'vue'
import { useI18n } from 'vue-i18n'

import { certificatesApi, type Certificate } from '@/api/certificates'
import { targetsApi, type Binding, type DeviceKind, type Target } from '@/api/targets'
import ActionButton from '@/components/ActionButton.vue'
import { targetCheckAddress, usesTargetAddress } from '@/composables/bindingCheck'
import { useApiError } from '@/composables/useApiError'

const props = defineProps<{
  target: Target
  kind: DeviceKind | null
  /** Null: a new binding. */
  binding: Binding | null
  /** Services already bound (a service takes one binding). */
  taken: readonly string[]
}>()

const show = defineModel<boolean>('show', { required: true })
const emit = defineEmits<{ saved: [binding: Binding] }>()

const i18n = useI18n()
const { t } = i18n
const te = (key: string) => i18n.te(key)
const describe = useApiError()

/** The API's page size limit; a tenant with more certificates can search by name. */
const CERT_LIMIT = 200

const service = ref<string | null>(null)
const certificateId = ref<string | null>(null)
const confirmAddress = ref('')
const certificates = ref<Certificate[]>([])
const loadingCerts = ref(false)
const saving = ref(false)
const error = ref<string | null>(null)

const serviceLabel = (name: string) =>
  te(`targets.services.${name}`) ? t(`targets.services.${name}`) : name

const serviceOptions = computed(() =>
  (props.kind?.services ?? []).map((s) => ({
    label: serviceLabel(s),
    value: s,
    disabled: props.binding === null && props.taken.includes(s),
  })),
)

/** WP-4c: empty on the management service = the target's own address; elsewhere not checked. */
const targetAddress = computed(() => targetCheckAddress(props.target))
const confirmHint = computed(() =>
  usesTargetAddress(props.kind ?? undefined, service.value)
    ? t('bindings.confirmHintManagement', { address: targetAddress.value })
    : t('bindings.confirmHintOther'),
)
const confirmPlaceholder = computed(() =>
  usesTargetAddress(props.kind ?? undefined, service.value)
    ? targetAddress.value
    : t('bindings.confirmPlaceholder'),
)

const certificateOptions = computed(() =>
  certificates.value
    .filter((c) => c.site_ids.length === 0 || c.site_ids.includes(props.target.site_id))
    .map((c) => ({ label: c.name, value: c.id })),
)

async function loadCertificates(): Promise<void> {
  loadingCerts.value = true
  try {
    const page = await certificatesApi.list(
      { tenant_id: props.target.tenant_id },
      'name',
      CERT_LIMIT,
      0,
    )
    certificates.value = page.items
  } catch (e) {
    error.value = describe(e)
  } finally {
    loadingCerts.value = false
  }
}

watch(show, (open) => {
  if (!open) return
  error.value = null
  service.value =
    props.binding?.service ??
    serviceOptions.value.find((o) => !o.disabled)?.value ??
    null
  certificateId.value = props.binding?.certificate_id ?? null
  confirmAddress.value = props.binding?.confirm ?? ''
  void loadCertificates()
})

const ready = computed(() => service.value !== null && certificateId.value !== null)

async function save(): Promise<void> {
  if (service.value === null || certificateId.value === null) return
  saving.value = true
  error.value = null
  const confirm = confirmAddress.value.trim() || null
  try {
    const saved = props.binding
      ? await targetsApi.updateBinding(props.binding.id, {
          ...(certificateId.value !== props.binding.certificate_id
            ? { certificate_id: certificateId.value }
            : {}),
          confirm,
        })
      : await targetsApi.createBinding(props.target.id, {
          service: service.value,
          certificate_id: certificateId.value,
          confirm,
        })
    show.value = false
    emit('saved', saved)
  } catch (e) {
    error.value = describe(e)
  } finally {
    saving.value = false
  }
}
</script>

<template>
  <n-modal
    v-model:show="show"
    preset="card"
    :title="binding ? t('bindings.edit') : t('bindings.create')"
    class="form-modal"
  >
    <n-form @submit.prevent="save">
      <n-alert
        v-if="error"
        type="error"
        :show-icon="false"
        class="gap"
      >
        {{ error }}
      </n-alert>
      <n-form-item
        :label="t('bindings.service')"
        required
      >
        <n-select
          v-model:value="service"
          :options="serviceOptions"
          :disabled="binding !== null"
        />
      </n-form-item>
      <n-form-item
        :label="t('bindings.certificate')"
        required
        :feedback="binding ? t('bindings.certificateChangeHint') : t('bindings.certificateHint')"
      >
        <n-select
          v-model:value="certificateId"
          :options="certificateOptions"
          :loading="loadingCerts"
          filterable
        />
      </n-form-item>
      <n-form-item
        :label="t('bindings.confirm')"
        :feedback="confirmHint"
      >
        <n-input
          v-model:value="confirmAddress"
          :maxlength="300"
          :placeholder="confirmPlaceholder"
          :input-props="{ spellcheck: false }"
        />
      </n-form-item>
      <n-space justify="end">
        <action-button @click="show = false">
          {{ t('common.cancel') }}
        </action-button>
        <n-button
          type="primary"
          attr-type="submit"
          :loading="saving"
          :disabled="!ready"
        >
          {{ binding ? t('common.save') : t('common.create') }}
        </n-button>
      </n-space>
    </n-form>
  </n-modal>
</template>

<style scoped>
.gap {
  margin-bottom: var(--space-3);
}
</style>
