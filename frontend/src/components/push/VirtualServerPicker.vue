<script setup lang="ts">
/**
 * FortiADC (M5 WP-4b, S-1..S-4): pick the certificate to replace starting from the virtual
 * server. The device's own path is virtual server -> client SSL profile -> certificate group ->
 * member; picking the server fills in the rest from the last read of the device and shows it
 * (`DevicePlace`). A group with several certificates (SNI) asks which one. The binding still
 * stores the group and the member (S-5), so two virtual servers sharing a group, in one VDOM or
 * in several, share one binding (M5 WP-4j); the form names the others. For a server whose own
 * profile uses a built-in group, a switch (off at first) leads to the group a push will create
 * (S-6, M5 WP-4c T-1): the binding then names that group, which is the person's consent.
 *
 * M5 WP-4k (K-1): another switch, off at first, adds a certificate for another domain to the
 * group instead of replacing one; the form gives the member it will get (`toAdd`).
 */
import { NAlert, NFormItem, NSelect, NSwitch, NText } from 'naive-ui'
import { computed, ref, watch } from 'vue'
import { useI18n } from 'vue-i18n'

import type { Binding, KnownCertificate, ScopeOption } from '@/api/targets'
import ActionButton from '@/components/ActionButton.vue'
import DevicePlace from '@/components/push/DevicePlace.vue'
import {
  blockedReason,
  offeredMembers,
  replacedGroup,
  scopeKey,
  serverText,
  soleMember,
  virtualServers,
} from '@/composables/targets'
import { usePushLabels } from '@/composables/usePushLabels'
import { bindingAt } from '@/composables/virtualServers'

const props = defineProps<{
  options: readonly ScopeOption[]
  /** The certificates of the read that are in the library. */
  certificates: readonly KnownCertificate[]
  /** The target's bindings: a place that has one is opened with it. */
  bindings: readonly Binding[]
  /** When the device was last read, under the list. */
  readText: string
  read: boolean
  reading: boolean
  /** Nothing picked although the person tried to save. */
  missing: boolean
  /** The member a push can add for the picked virtual server; null: none can be added. */
  toAdd: ScopeOption | null
}>()

/** The key (`scopeKey`) of the picked member, or null. */
const picked = defineModel<string | null>({ required: true })
const emit = defineEmits<{ read: [] }>()

const i18n = useI18n()
const { t } = i18n
const te = (key: string) => i18n.te(key)
const pushLabels = usePushLabels()

/** The picked virtual server: the form fills in its address (M5 WP-4e). */
const server = defineModel<string | null>('server', { default: null })
/** The push adds a certificate to the group; asked again for each server. */
const adds = defineModel<boolean>('adds', { default: false })
/** The push creates the certificate group; asked again for each server. */
const create = ref(false)
const choices = computed(() => virtualServers(props.options))
const choice = computed(() => choices.value.find((c) => c.name === server.value) ?? null)
const members = computed(() => offeredMembers(choice.value, create.value))
const member = computed(() => members.value.find((m) => scopeKey(m.scope) === picked.value) ?? null)

/** The only certificate of a server is picked with it; of several the person picks one. */
function pickSole(): void {
  const only = adds.value ? null : soleMember(members.value)
  picked.value = only ? scopeKey(only.scope) : null
}
watch(server, () => {
  // Already bound to the group its next push creates: that was agreed to then.
  create.value = bindingAt(choice.value?.create, props.bindings) !== null
  adds.value = false
  pickSole()
})
watch([create, adds], pickSole)
/** After another read: what is no longer there is no longer picked; a server that got its only
 * certificate since has it picked. */
watch(choices, (list) => {
  if (!list.some((c) => c.name === server.value)) server.value = null
  else if (!member.value) pickSole()
})

const serverOptions = computed(() =>
  choices.value.map((c) => ({ label: serverText(c.name), value: c.name })),
)

const reason = (code: string) =>
  te(`bindings.inventory.unsupported.${code}`) ? t(`bindings.inventory.unsupported.${code}`) : code

const memberOptions = computed(() =>
  members.value.map((m) => ({
    label: [
      pushLabels.groupMember(m, props.certificates),
      ...(m.unsupported ? [reason(m.unsupported)] : []),
    ].join(' · '),
    value: scopeKey(m.scope),
    disabled: m.unsupported !== null,
  })),
)

/** Why nothing of this server's group can be replaced, with what to do about it. */
const blocked = computed(() => {
  const code = blockedReason(members.value)
  if (code === null) return null
  if (code === 'global_group') return t('bindings.virtualServer.globalGroup')
  if (code !== 'built_in') return reason(code)
  return choice.value?.create
    ? t('bindings.virtualServer.builtIn')
    : t('bindings.virtualServer.builtInProfile')
})

const replaced = computed(() => replacedGroup(member.value))

const feedback = computed(() => {
  if (props.missing) return t('bindings.virtualServer.required')
  return props.read && choices.value.length === 0
    ? `${props.readText} ${t('bindings.virtualServer.none')}`
    : props.readText
})
</script>

<template>
  <n-form-item
    :label="t('bindings.virtualServer.server')"
    required
    :feedback="feedback"
    :validation-status="missing ? 'error' : undefined"
  >
    <div class="pick-row">
      <n-select
        v-model:value="server"
        :options="serverOptions"
        :placeholder="t('bindings.virtualServer.placeholder')"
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
  <n-form-item
    v-if="choice?.create"
    :label="t('bindings.virtualServer.createGroup')"
  >
    <div class="switch-row">
      <n-switch v-model:value="create" />
      <n-text depth="3">
        {{ t('bindings.virtualServer.createGroupHint') }}
      </n-text>
    </div>
  </n-form-item>
  <n-alert
    v-if="blocked"
    type="warning"
    :show-icon="false"
    class="gap"
  >
    {{ blocked }}
  </n-alert>
  <n-form-item
    v-if="toAdd !== null"
    :label="t('bindings.virtualServer.add')"
  >
    <div class="switch-row">
      <n-switch v-model:value="adds" />
      <n-text depth="3">
        {{ t('bindings.virtualServer.addHint') }}
      </n-text>
    </div>
  </n-form-item>
  <n-form-item
    v-if="!blocked && !adds && members.length > 1"
    :label="t('bindings.virtualServer.certificate')"
    required
    :feedback="t('bindings.virtualServer.certificateHint')"
  >
    <n-select
      v-model:value="picked"
      :options="memberOptions"
      :placeholder="t('bindings.virtualServer.certificatePlaceholder')"
    />
  </n-form-item>
  <device-place
    v-if="server !== null && adds && toAdd !== null"
    :server="server"
    :option="toAdd"
    :certificates="certificates"
    :present="members"
  />
  <device-place
    v-else-if="server !== null && member"
    :server="server"
    :option="member"
    :certificates="certificates"
  />
  <n-alert
    v-if="replaced !== null"
    type="info"
    :show-icon="false"
    class="gap"
  >
    {{ t('bindings.virtualServer.willCreate', { group: replaced }) }}
  </n-alert>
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
