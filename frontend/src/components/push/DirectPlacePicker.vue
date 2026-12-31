<script setup lang="ts">
/**
 * FortiADC: the place of a setting that names its certificate itself (M5 WP-4n), picked from the
 * last read of the device. A real server SSL profile is shown with the real server pools and the
 * virtual servers that use it (N-9); the device's built-in ones cannot be changed and are not
 * offered (N-4). The DNS setting is one per device, or one per VDOM, and picked by itself when it
 * is the only one; a version without it offers none (N-14).
 */
import { NAlert, NFormItem, NSelect, NText } from 'naive-ui'
import { computed, watch } from 'vue'
import { useI18n } from 'vue-i18n'

import type { KnownCertificate, ScopeOption } from '@/api/targets'
import ActionButton from '@/components/ActionButton.vue'
import DevicePlace from '@/components/push/DevicePlace.vue'
import { DNS_TLS, SERVER_SSL, dnsPorts, optionPlace, usersOf } from '@/composables/directServices'
import { scopeKey } from '@/composables/targets'
import { usePushLabels } from '@/composables/usePushLabels'

const props = defineProps<{
  service: string
  options: readonly ScopeOption[]
  certificates: readonly KnownCertificate[]
  /** The device has been read. */
  read: boolean
  readText: string
  reading: boolean
  truncated: boolean
  /** Nothing is picked and the form was sent. */
  missing: boolean
}>()
const picked = defineModel<string | null>({ required: true })
const emit = defineEmits<{ read: [] }>()

const { t } = useI18n()
const pushLabels = usePushLabels()

const option = computed(
  () => props.options.find((o) => scopeKey(o.scope) === picked.value) ?? null,
)

function port(name: string, value: string | null): string {
  return value === null
    ? t('bindings.direct.portOff', { name })
    : t('bindings.direct.portOn', { name, port: value })
}
/** Which of the two DNS services are on. */
function dnsText(of: ScopeOption): string {
  const { dot, dohs } = dnsPorts(of)
  return [port('DNS over TLS', dot), port('DNS over HTTPS', dohs)].join(' · ')
}
const dnsOff = computed(() => {
  if (props.service !== DNS_TLS || option.value === null) return false
  const { dot, dohs } = dnsPorts(option.value)
  return dot === null && dohs === null
})

function label(of: ScopeOption): string {
  const users = usersOf(of)
  return [
    optionPlace(of, props.options) || pushLabels.service(props.service),
    ...(props.service === SERVER_SSL && users.length > 0
      ? [t('bindings.inventory.usedBy', { names: users.join(t('common.listSeparator')) })]
      : []),
    ...(props.service === SERVER_SSL && users.length === 0
      ? [t('bindings.inventory.unusedProfile')]
      : []),
    ...(props.service === DNS_TLS ? [dnsText(of)] : []),
  ].join(' · ')
}
const choices = computed(() =>
  props.options.map((o) => ({
    label: label(o),
    value: scopeKey(o.scope),
    disabled: o.unsupported !== null,
  })),
)

const feedback = computed(() => {
  if (props.missing) return t(`bindings.direct.required.${props.service}`)
  return [
    props.readText,
    ...(props.truncated ? [t('bindings.inventory.truncated')] : []),
    ...(props.service === SERVER_SSL ? [t('bindings.direct.ownOnly')] : []),
  ].join(' ')
})

// Only one place to choose: nothing to ask.
watch(
  () => (props.service === DNS_TLS && props.options.length === 1 ? props.options[0] : undefined),
  (only) => {
    if (only && picked.value === null) picked.value = scopeKey(only.scope)
  },
  { immediate: true },
)
</script>

<template>
  <n-form-item
    :label="t(`bindings.direct.place.${service}`)"
    required
    :feedback="feedback"
    :validation-status="missing ? 'error' : undefined"
  >
    <div class="pick-row">
      <n-select
        v-model:value="picked"
        :options="choices"
        :placeholder="t(`bindings.direct.placeholder.${service}`)"
        filterable
        clearable
        class="pick-select"
      />
      <action-button
        :loading="reading"
        @click="emit('read')"
      >
        {{ t('bindings.inventory.read') }}
      </action-button>
    </div>
  </n-form-item>
  <n-alert
    v-if="read && options.length === 0"
    type="info"
    :show-icon="false"
    class="gap"
  >
    {{ t(`bindings.direct.none.${service}`) }}
  </n-alert>
  <device-place
    v-if="option && service === SERVER_SSL"
    :server="null"
    :option="option"
    :certificates="certificates"
  />
  <n-text
    v-else-if="option"
    depth="3"
    class="crx-help gap block"
  >
    {{ t('bindings.inventory.uses', { certificate: option.details.certificate ?? t('common.none') }) }}
  </n-text>
  <n-alert
    v-if="dnsOff"
    type="warning"
    :show-icon="false"
    class="gap"
  >
    {{ t('bindings.direct.dnsOff') }}
  </n-alert>
</template>

<style scoped>
.pick-row {
  display: flex;
  gap: var(--space-2);
  width: 100%;
}

.pick-select {
  flex: 1;
  min-width: 0;
}

.gap {
  margin-bottom: var(--space-3);
}

.block {
  display: block;
}
</style>
