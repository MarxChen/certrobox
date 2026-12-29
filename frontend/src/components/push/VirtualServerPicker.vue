<script setup lang="ts">
/**
 * FortiADC (M5 WP-4b, S-1..S-4): pick the certificate to replace starting from the virtual
 * server. The device's own path is virtual server -> client SSL profile -> certificate group ->
 * member; picking the server fills in the rest from the last read of the device and shows it
 * (`DevicePlace`). A group with several certificates (SNI) asks which one. The binding still
 * stores the group and the member (S-5), so two virtual servers sharing a group, in one VDOM or
 * in several, share one binding (M5 WP-4j); the form names the others.
 *
 * M5 WP-4p (O-1): a server that uses a built-in or a shared group gets a group of its own, unless
 * the person switches that off. The binding then names the group the push creates, which is the
 * person's consent; the text below tells what changes on the device (O-2). It takes over the
 * other certificates of the group in use (O-3). A client SSL profile that several servers use is
 * not split: the person is told which ones, and what to do (O-4).
 *
 * M5 WP-4k (K-1): another switch, off at first, adds a certificate for another domain to the
 * group instead of replacing one; the form gives the member it will get (`toAdd`).
 */
import { NAlert, NFormItem, NSelect, NSwitch, NText } from 'naive-ui'
import { computed, watch } from 'vue'
import { useI18n } from 'vue-i18n'

import type { KnownCertificate, ScopeOption } from '@/api/targets'
import ActionButton from '@/components/ActionButton.vue'
import DevicePlace from '@/components/push/DevicePlace.vue'
import {
  blockedReason,
  gainsOwnGroup,
  offeredMembers,
  profileOf,
  replacedGroup,
  scopeKey,
  serverText,
  soleMember,
  virtualServers,
} from '@/composables/targets'
import { usePushLabels } from '@/composables/usePushLabels'

const props = defineProps<{
  options: readonly ScopeOption[]
  /** The certificates of the read that are in the library. */
  certificates: readonly KnownCertificate[]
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
/** The push creates a certificate group for the server alone; asked again for each server. */
const create = defineModel<boolean>('create', { default: false })
const choices = computed(() => virtualServers(props.options))
const choice = computed(() => choices.value.find((c) => c.name === server.value) ?? null)
const members = computed(() => offeredMembers(choice.value, create.value))
const member = computed(() => members.value.find((m) => scopeKey(m.scope) === picked.value) ?? null)

/** A group of its own is worth having, and why a push cannot create it (null: it can). */
const gains = computed(() => gainsOwnGroup(choice.value))
const refused = computed(() => (gains.value ? blockedReason(choice.value?.creates ?? []) : null))
const offersCreate = computed(() => gains.value && refused.value === null)

/** The only certificate of a server is picked with it; of several the person picks one. */
function pickSole(): void {
  const only = adds.value ? null : soleMember(members.value)
  picked.value = only ? scopeKey(only.scope) : null
}
// Also when a new read tells what the last one, from before WP-4p, did not.
watch([server, offersCreate], ([, offers], [before]) => {
  create.value = offers
  if (server.value !== before) adds.value = false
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

const names = (servers: readonly string[]) =>
  servers.map(serverText).join(t('common.listSeparator'))

/** Why the server cannot get a group of its own, with what to do about it. */
const refusedText = computed(() => {
  const [first] = choice.value?.creates ?? []
  if (refused.value === null || !first || server.value === null) return null
  if (refused.value !== 'shared_profile') {
    return t('bindings.virtualServer.createRefused', { reason: reason(refused.value) })
  }
  return t('bindings.virtualServer.sharedProfile', {
    profile: profileOf(server.value, first) ?? t('common.none'),
    names: names(first.used_by.filter((name) => name !== server.value)),
  })
})

/** Nothing of this server's group can be replaced. */
const blocked = computed(() => blockedReason(members.value))
/** Why, with what to do about it. */
const blockedText = computed(() => {
  const code = blocked.value
  if (code === null) return null
  if (code === 'global_group') return t('bindings.virtualServer.globalGroup')
  if (code !== 'built_in') return reason(code)
  if (refused.value !== null) return null
  return offersCreate.value
    ? t('bindings.virtualServer.builtIn')
    : t('bindings.virtualServer.builtInProfile')
})

/** The picked place, on the device or still to be made. */
const place = computed(() => (adds.value ? props.toAdd : member.value))
/** What the push does to create the group. */
const willCreate = computed(() => {
  const group = replacedGroup(place.value)
  if (group === null || !place.value || server.value === null) return null
  return t('bindings.virtualServer.willCreate', {
    group,
    own: String(place.value.scope.group),
    profile: profileOf(server.value, place.value) ?? t('common.none'),
  })
})
/** The certificates it takes over besides the picked one. */
const carried = computed(() =>
  willCreate.value === null || adds.value ? [] : members.value.filter((m) => m !== member.value),
)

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
    v-if="offersCreate"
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
    v-if="refusedText"
    type="warning"
    :show-icon="false"
    class="gap"
  >
    {{ refusedText }}
  </n-alert>
  <n-alert
    v-if="blockedText"
    type="warning"
    :show-icon="false"
    class="gap"
  >
    {{ blockedText }}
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
    v-if="blocked === null && !adds && members.length > 1"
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
    v-if="server !== null && place"
    :server="server"
    :option="place"
    :certificates="certificates"
    :present="adds ? members : carried"
  />
  <n-alert
    v-if="willCreate"
    type="info"
    :show-icon="false"
    class="gap"
  >
    {{ willCreate }}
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
