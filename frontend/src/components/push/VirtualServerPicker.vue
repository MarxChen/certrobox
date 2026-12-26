<script setup lang="ts">
/**
 * FortiADC (M5 WP-4b, S-1..S-4): pick the certificate to replace starting from the virtual
 * server. The device's own path is virtual server -> client SSL profile -> certificate group ->
 * member; picking the server fills in the rest from the last read of the device and shows it as
 * a stair of steps. A group with several certificates (SNI) asks which one. The binding still
 * stores the group and the member (S-5), so two virtual servers sharing a group never get two
 * bindings on one member; a group of `global` is shared by the servers of every VDOM, which are
 * named before saving (M5 WP-4i). For a server whose own profile uses a built-in group, a switch (off
 * at first) leads to the group a push will create (S-6, M5 WP-4c T-1): the binding then names
 * that group, which is the person's consent.
 */
import { NAlert, NFormItem, NSelect, NSwitch, NText } from 'naive-ui'
import { computed, ref, watch } from 'vue'
import { useI18n } from 'vue-i18n'

import type { ScopeOption } from '@/api/targets'
import ActionButton from '@/components/ActionButton.vue'
import {
  blockedReason,
  isGlobalGroup,
  offeredMembers,
  placeSteps,
  replacedGroup,
  scopeKey,
  soleMember,
  virtualServers,
} from '@/composables/targets'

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

/** The picked virtual server: the form fills in its address (M5 WP-4e). */
const server = defineModel<string | null>('server', { default: null })
/** The push creates the certificate group; asked again for each server. */
const create = ref(false)
const choices = computed(() => virtualServers(props.options))
const choice = computed(() => choices.value.find((c) => c.name === server.value) ?? null)
const members = computed(() => offeredMembers(choice.value, create.value))
const member = computed(() => members.value.find((m) => scopeKey(m.scope) === picked.value) ?? null)

/** The only certificate of a server is picked with it; of several the person picks one. */
function pickSole(): void {
  const only = soleMember(members.value)
  picked.value = only ? scopeKey(only.scope) : null
}
watch(server, () => {
  create.value = false
  pickSole()
})
watch(create, pickSole)
/** After another read: what is no longer there is no longer picked; a server that got its only
 * certificate since has it picked. */
watch(choices, (list) => {
  if (!list.some((c) => c.name === server.value)) server.value = null
  else if (!member.value) pickSole()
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
  if (code === 'global_group') return t('bindings.virtualServer.globalGroup')
  if (code !== 'built_in') return reason(code)
  return choice.value?.create
    ? t('bindings.virtualServer.builtIn')
    : t('bindings.virtualServer.builtInProfile')
})

const steps = computed(() =>
  server.value !== null && member.value ? placeSteps(server.value, member.value) : [],
)
const replaced = computed(() => replacedGroup(member.value))

const others = computed(() => (member.value?.used_by ?? []).filter((n) => n !== server.value))
const shared = computed(() => {
  if (others.value.length === 0) return null
  const names = others.value.join(t('common.listSeparator'))
  if (isGlobalGroup(member.value?.scope)) return t('bindings.virtualServer.globalShared', { names })
  return replaced.value === null
    ? t('bindings.virtualServer.shared', { names })
    : t('bindings.virtualServer.sharedProfile', { names })
})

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
  <div
    v-if="steps.length > 0"
    class="place gap"
  >
    <div class="place-title">
      {{ t('bindings.virtualServer.path') }}
    </div>
    <ol class="place-steps">
      <li
        v-for="(step, index) in steps"
        :key="step.kind"
        class="place-step"
        :class="{ 'place-step--child': index > 0 }"
        :style="{ '--place-depth': Math.max(index - 1, 0) }"
      >
        <span class="place-kind">{{ t(`bindings.virtualServer.steps.${step.kind}`) }}</span>
        <span class="place-name">{{ step.name ?? t('common.none') }}</span>
        <span
          v-if="step.note"
          class="place-note"
        >{{ t(`bindings.virtualServer.notes.${step.note}`) }}</span>
      </li>
    </ol>
  </div>
  <n-alert
    v-if="replaced !== null"
    type="info"
    :show-icon="false"
    class="gap"
  >
    {{ t('bindings.virtualServer.willCreate', { group: replaced }) }}
  </n-alert>
  <n-alert
    v-if="shared"
    type="warning"
    :show-icon="false"
    class="gap"
  >
    {{ shared }}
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

.place {
  padding: var(--space-3) var(--space-4);
  background: var(--bg-200);
  border: 1px solid var(--input-border);
  border-radius: var(--radius-md);
}

.place-title {
  margin-bottom: var(--space-2);
  font-weight: 600;
}

.place-steps {
  margin: 0;
  padding: 0;
  list-style: none;
}

.place-step {
  display: flex;
  flex-wrap: wrap;
  align-items: baseline;
  gap: 0 var(--space-2);
  padding: var(--space-1) 0;
}

/* Each step sits one stair below its parent, joined by an elbow line. */
.place-step--child {
  position: relative;
  margin-left: calc(var(--place-depth) * var(--space-5));
  padding-left: var(--space-5);
}

.place-step--child::before {
  position: absolute;
  top: calc(var(--space-1) * -1);
  left: var(--space-2);
  width: var(--space-3);
  height: 1.25em;
  border-bottom: 1px solid var(--input-border);
  border-left: 1px solid var(--input-border);
  content: '';
}

.place-kind {
  color: var(--ink-muted);
}

.place-name {
  font-weight: 600;
  overflow-wrap: anywhere;
}

.place-note {
  padding: 0 var(--space-2);
  color: var(--ink-muted);
  background: var(--bg-300);
  border-radius: var(--radius-pill);
}
</style>
