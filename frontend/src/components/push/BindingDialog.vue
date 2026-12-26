<script setup lang="ts">
/**
 * Create or edit a binding: one certificate on one service of a target, with its SSL Check
 * address (where the service presents the certificate; checked before and after a push). Only certificates of the target's tenant that are shared by
 * the whole tenant or linked to the target's Site are offered (W2-b; the API checks again).
 *
 * M5 WP-2b (W2b-a): for a device that can be read, a new binding's scope can be picked from the
 * last read of the device (server policies, SNI entries with the policies using them); the
 * picked scope fills the fields below, which stay editable (manual entry still works).
 * FortiADC's certificate group is picked by virtual server (M5 WP-4b): the group and member are
 * filled in; manual entry shows their fields instead of the virtual server. The server's address
 * is filled in as the SSL Check address, and another address gets a warning, also when editing
 * (M5 WP-4e; it may be right behind NAT, so it can be saved).
 */
import {
  NAlert,
  NButton,
  NForm,
  NFormItem,
  NInput,
  NModal,
  NSelect,
  NSpace,
  NSwitch,
  NText,
} from 'naive-ui'
import { computed, ref, watch } from 'vue'
import { useI18n } from 'vue-i18n'

import { ApiError } from '@/api/client'
import { certificatesApi, type Certificate } from '@/api/certificates'
import {
  targetsApi,
  type Binding,
  type DeviceKind,
  type ScopeOption,
  type Target,
  type TargetInventory,
} from '@/api/targets'
import ActionButton from '@/components/ActionButton.vue'
import DeviceFormFields from '@/components/push/DeviceFormFields.vue'
import VirtualServerPicker from '@/components/push/VirtualServerPicker.vue'
import { targetCheckAddress, usesTargetAddress } from '@/composables/bindingCheck'
import { otherAddress, refilled, serverAddress } from '@/composables/sslCheckAddress'
import {
  initialValues,
  inventoryOptions,
  pickedValues,
  problems,
  sameScope,
  schemaFields,
  scopeKey,
  servedThrough,
  serviceAvailable,
  toBody,
  unusedOption,
  type FieldValue,
} from '@/composables/targets'
import { useApiError } from '@/composables/useApiError'
import { useInventoryReadError } from '@/composables/useInventoryReadError'
import { useLabels } from '@/composables/useLabels'
import { usePushLabels } from '@/composables/usePushLabels'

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
const pushLabels = usePushLabels()

const serviceOptions = computed(() =>
  (props.kind?.services ?? []).map((s) => ({
    label: serviceLabel(s),
    value: s,
    // Services with a scope (M5 WP-1) take one binding per scope, so they stay selectable.
    disabled: props.binding === null && !serviceAvailable(props.kind, s, props.taken),
  })),
)

/** The scope form of the chosen service; a binding's scope is fixed once created (W1-c). */
const scopeFields = computed(() =>
  service.value === null ? [] : schemaFields(props.kind?.scopes?.[service.value]),
)
const scopeValues = ref<Record<string, FieldValue>>({})
const tried = ref(false)
const serverFields = ref<string[]>([])
const scopeProblems = computed(() =>
  tried.value ? problems(scopeFields.value, scopeValues.value) : {},
)
watch(scopeFields, (fields) => {
  scopeValues.value = initialValues(fields)
  serverFields.value = []
})

// --- picking the scope from the device (M5 WP-2b) ---------------------------------------------

const labels = useLabels()
const inventory = ref<TargetInventory | null>(null)
const reading = ref(false)
const picked = ref<string | null>(null)
const offersInventory = computed(
  () => props.binding === null && props.kind?.inventory === true && scopeFields.value.length > 0,
)
/** FortiADC (M5 WP-4b): the place is picked by virtual server; `manual` shows the fields. */
const byServer = computed(() => offersInventory.value && service.value === 'cert_group')
const manual = ref(false)
const readText = computed(() =>
  inventory.value?.read_at
    ? t('bindings.inventory.readAt', { time: labels.dateTime(inventory.value.read_at) })
    : t('bindings.inventory.never'),
)
const options = computed(() => inventoryOptions(inventory.value?.inventory, service.value))
const pickedOption = computed(
  () => options.value.find((o) => scopeKey(o.scope) === picked.value) ?? null,
)
const unsupportedLabel = (code: string) =>
  te(`bindings.inventory.unsupported.${code}`) ? t(`bindings.inventory.unsupported.${code}`) : code

function optionLabel(option: ScopeOption): string {
  const parts = [pushLabels.scope(option.scope)]
  if (option.details.certificate) {
    parts.push(t('bindings.inventory.uses', { certificate: option.details.certificate }))
  }
  const through = servedThrough(service.value)
  if (through) {
    parts.push(
      option.used_by.length > 0
        ? t('bindings.inventory.usedBy', {
            names: option.used_by.join(t('common.listSeparator')),
          })
        : t(`bindings.inventory.${through.unused}`),
    )
  }
  if (option.unsupported) parts.push(unsupportedLabel(option.unsupported))
  return parts.join(' · ')
}

const pickOptions = computed(() =>
  options.value.map((o) => ({
    label: optionLabel(o),
    value: scopeKey(o.scope),
    disabled: o.unsupported !== null,
  })),
)
const pickFeedback = computed(() => {
  const read = inventory.value?.read_at
  if (!read) return t('bindings.inventory.never')
  const parts = [t('bindings.inventory.readAt', { time: labels.dateTime(read) })]
  if (inventory.value?.inventory?.truncated) parts.push(t('bindings.inventory.truncated'))
  parts.push(t('bindings.inventory.pickHint'))
  return parts.join(' ')
})
/** The picked place serves nobody (an SNI configuration or certificate group nothing uses). */
const unusedWarning = computed(() =>
  unusedOption(service.value, pickedOption.value)
    ? t(`bindings.inventory.${servedThrough(service.value)?.unused}Warning`)
    : null,
)

watch(service, () => {
  picked.value = null
})
watch(pickedOption, (option) => {
  // From empty fields: a root option has no `adom` / `vdom`, and one picked before must not
  // leave its own (M5 WP-2i).
  if (option) scopeValues.value = pickedValues(scopeFields.value, option.scope)
  // Hidden fields must not keep the place of a server picked before (WP-4b).
  else if (byServer.value && !manual.value) scopeValues.value = initialValues(scopeFields.value)
})
/** The two ways replace each other (the virtual server is not asked for in manual entry): typing
 * starts from what was picked, picking starts over. */
watch(manual, (on) => {
  if (!byServer.value) return
  picked.value = null
  if (!on) scopeValues.value = initialValues(scopeFields.value)
})

// --- the SSL Check address of a FortiADC virtual server (M5 WP-4e) ----------------------------

const server = ref<string | null>(null)
const filled = ref<string | null>(null)
/** The place in the last read: the bound one when editing, else the picked or typed one. */
const place = computed(() => {
  if (pickedOption.value) return pickedOption.value
  const scope = props.binding?.scope ?? toBody(scopeFields.value, scopeValues.value)
  return options.value.find((o) => sameScope(o.scope, scope as ScopeOption['scope'])) ?? null
})
watch([pickedOption, server], ([option, name]) => {
  if (!byServer.value || manual.value) return
  const next = serverAddress(option, name)
  confirmAddress.value = refilled(confirmAddress.value, filled.value, next)
  filled.value = next
})
const addressWarning = computed(() => {
  const right = otherAddress(place.value, confirmAddress.value)
  return right === null
    ? null
    : t('bindings.confirmOtherAddress', { addresses: right.join(t('common.listSeparator')) })
})

/** A failed read of the device: its code in words (a 502 carries the Connector's code). */
const describeRead = useInventoryReadError()

async function loadInventory(): Promise<void> {
  inventory.value = null
  if (props.kind?.inventory !== true) return
  try {
    inventory.value = await targetsApi.inventory(props.target.id)
  } catch {
    // Manual entry still works.
    inventory.value = null
  }
}

async function readNow(): Promise<void> {
  reading.value = true
  error.value = null
  try {
    inventory.value = await targetsApi.readInventory(props.target.id)
  } catch (e) {
    error.value = describeRead(e)
  } finally {
    reading.value = false
  }
}

/** WP-4c: empty on the management service = the target's own address; elsewhere not checked. */
const targetAddress = computed(() => targetCheckAddress(props.target))
const confirmHint = computed(() => {
  if (usesTargetAddress(props.kind ?? undefined, service.value)) {
    return t('bindings.confirmHintManagement', { address: targetAddress.value })
  }
  // M5 WP-3 (W3-d): where the service listens, when that is not the management address.
  const where = `bindings.confirmHintService.${service.value ?? ''}`
  return service.value !== null && te(where)
    ? `${t('bindings.confirmHintOther')} ${t(where)}`
    : t('bindings.confirmHintOther')
})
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
  tried.value = false
  serverFields.value = []
  service.value =
    props.binding?.service ??
    serviceOptions.value.find((o) => !o.disabled)?.value ??
    null
  certificateId.value = props.binding?.certificate_id ?? null
  confirmAddress.value = props.binding?.confirm ?? ''
  picked.value = null
  server.value = null
  filled.value = null
  manual.value = false
  void loadCertificates()
  void loadInventory()
})

const ready = computed(() => service.value !== null && certificateId.value !== null)

async function save(): Promise<void> {
  if (service.value === null || certificateId.value === null) return
  tried.value = true
  serverFields.value = []
  if (props.binding === null && Object.keys(scopeProblems.value).length > 0) return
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
          ...(scopeFields.value.length > 0
            ? { scope: toBody(scopeFields.value, scopeValues.value) }
            : {}),
          certificate_id: certificateId.value,
          confirm,
        })
    show.value = false
    emit('saved', saved)
  } catch (e) {
    if (e instanceof ApiError && e.code === 'binding_scope_invalid') {
      serverFields.value = [...e.items]
      // The refused fields are named on the form.
      manual.value = true
      error.value = t('errors.binding_scope_invalid')
    } else {
      error.value = describe(e)
    }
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
        v-if="binding && Object.keys(binding.scope).length > 0"
        :label="t('bindings.scope')"
        :feedback="t('bindings.scopeHint')"
      >
        {{ pushLabels.scope(binding.scope) }}
      </n-form-item>
      <template v-if="byServer">
        <virtual-server-picker
          v-if="!manual"
          v-model="picked"
          v-model:server="server"
          :options="options"
          :read="inventory?.inventory != null"
          :read-text="readText"
          :reading="reading"
          :missing="Object.keys(scopeProblems).length > 0"
          @read="readNow"
        />
        <n-form-item :label="t('bindings.virtualServer.manual')">
          <div class="switch-row">
            <n-switch v-model:value="manual" />
            <n-text depth="3">
              {{ t('bindings.virtualServer.manualHint') }}
            </n-text>
          </div>
        </n-form-item>
      </template>
      <n-form-item
        v-else-if="offersInventory"
        :label="t('bindings.inventory.pick')"
        :feedback="pickFeedback"
      >
        <div class="pick-row">
          <n-select
            v-model:value="picked"
            :options="pickOptions"
            :placeholder="t('bindings.inventory.pickPlaceholder')"
            filterable
            clearable
            class="pick-select"
          />
          <action-button
            :loading="reading"
            @click="readNow"
          >
            {{ t('bindings.inventory.read') }}
          </action-button>
        </div>
      </n-form-item>
      <n-alert
        v-if="offersInventory && unusedWarning"
        type="warning"
        :show-icon="false"
        class="gap"
      >
        {{ unusedWarning }}
      </n-alert>
      <device-form-fields
        v-if="!binding && scopeFields.length > 0 && (!byServer || manual)"
        v-model="scopeValues"
        :fields="scopeFields"
        :problems="scopeProblems"
        :server-fields="serverFields"
      />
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
      <n-alert
        v-if="addressWarning"
        type="warning"
        :show-icon="false"
        class="gap"
      >
        {{ addressWarning }}
      </n-alert>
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

.pick-row {
  display: flex;
  gap: var(--space-2);
  width: 100%;
}

.pick-select {
  flex: 1;
  min-width: 0;
}

.switch-row {
  display: flex;
  align-items: center;
  gap: var(--space-2);
}
</style>
