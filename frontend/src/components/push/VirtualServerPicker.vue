<script setup lang="ts">
/**
 * FortiADC (M5 WP-4b, S-1..S-4): pick the certificate to replace starting from the virtual
 * server. The device's own path is virtual server -> client SSL profile -> certificate group ->
 * member; picking the server fills in the rest from the last read of the device. A group with
 * several certificates (SNI) asks which one. The binding still stores the group and the member
 * (S-5), so two virtual servers sharing a group never get two bindings on one member.
 */
import { NAlert, NFormItem, NSelect, NText } from 'naive-ui'
import { computed, ref, watch } from 'vue'
import { useI18n } from 'vue-i18n'

import type { ScopeOption } from '@/api/targets'
import ActionButton from '@/components/ActionButton.vue'
import { blockedReason, scopeKey, soleMember, virtualServers } from '@/composables/targets'

const props = defineProps<{
  options: readonly ScopeOption[]
  /** When the device was last read, under the list. */
  readText: string
  read: boolean
  reading: boolean
  /** Nothing picked although the person tried to save. */
  missing: boolean
}>()

/** The key (`scopeKey`) of the picked member, or null. */
const picked = defineModel<string | null>({ required: true })
const emit = defineEmits<{ read: [] }>()

const i18n = useI18n()
const { t } = i18n
const te = (key: string) => i18n.te(key)

const server = ref<string | null>(null)
const choices = computed(() => virtualServers(props.options))
const members = computed(() => choices.value.find((c) => c.name === server.value)?.members ?? [])
const member = computed(() => members.value.find((m) => scopeKey(m.scope) === picked.value) ?? null)

/** The only certificate of a server is picked with it; of several the person picks one. */
watch(server, () => {
  const only = soleMember(members.value)
  picked.value = only ? scopeKey(only.scope) : null
})
/** After another read: what is no longer there is no longer picked. */
watch(choices, (list) => {
  if (!list.some((c) => c.name === server.value)) server.value = null
  else if (!member.value) picked.value = null
})

const serverOptions = computed(() => choices.value.map((c) => ({ label: c.name, value: c.name })))

const reason = (code: string) =>
  te(`bindings.inventory.unsupported.${code}`) ? t(`bindings.inventory.unsupported.${code}`) : code

const memberOptions = computed(() =>
  members.value.map((m) => ({
    label: [
      m.details.certificate ?? t('common.none'),
      t('bindings.virtualServer.member', { member: m.scope.member }),
      ...(m.details.default ? [t('bindings.virtualServer.default')] : []),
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
  return code === 'built_in' ? t('bindings.virtualServer.builtIn') : reason(code)
})

const others = computed(() => (member.value?.used_by ?? []).filter((n) => n !== server.value))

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
  <n-alert
    v-if="blocked"
    type="warning"
    :show-icon="false"
    class="gap"
  >
    {{ blocked }}
  </n-alert>
  <n-form-item
    v-else-if="members.length > 1"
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
  <n-form-item
    v-if="member"
    :label="t('bindings.virtualServer.path')"
  >
    <n-text>
      {{
        t('bindings.virtualServer.pathText', {
          profile: member.details.profile ?? t('common.none'),
          group: member.scope.group,
          member: member.scope.member,
          certificate: member.details.certificate ?? t('common.none'),
        })
      }}
    </n-text>
  </n-form-item>
  <n-alert
    v-if="others.length > 0"
    type="warning"
    :show-icon="false"
    class="gap"
  >
    {{ t('bindings.virtualServer.shared', { names: others.join(t('common.listSeparator')) }) }}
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
</style>
