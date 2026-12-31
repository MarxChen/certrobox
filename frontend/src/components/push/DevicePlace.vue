<script setup lang="ts">
/**
 * Where on a FortiADC a certificate is, as a stair of steps (M5 WP-4b S-2): virtual server ->
 * client SSL profile -> certificate group -> member -> certificate. Shown when a binding is added
 * and, since M5 WP-4m2, when it is changed. A real server SSL profile (M5 WP-4n) is below the
 * virtual servers and real server pools that use it.
 */
import { computed } from 'vue'
import { useI18n } from 'vue-i18n'

import type { KnownCertificate, ScopeOption } from '@/api/targets'
import { profileSteps } from '@/composables/directServices'
import { placeSteps, replacedGroup } from '@/composables/targets'
import { usePushLabels } from '@/composables/usePushLabels'
import { knownCertificate } from '@/composables/virtualServers'

const props = defineProps<{
  /** The virtual server, as `used_by` names it; null for a real server SSL profile. */
  server: string | null
  /** The member, or the profile, in the last read. */
  option: ScopeOption
  /** The certificates of the read that are in the library. */
  certificates: readonly KnownCertificate[]
  /** With a member still to be added (M5 WP-4k): those the group has now. With a group still to be
   * created (M5 WP-4p): those it takes over from the group in use. */
  present?: readonly ScopeOption[]
}>()

const { t } = useI18n()
const pushLabels = usePushLabels()

const steps = computed(() => {
  const known = knownCertificate(props.option, props.certificates)
  const path =
    props.server === null
      ? profileSteps(props.option, t('common.listSeparator'))
      : placeSteps(props.server, props.option)
  return path.map((step) => {
    const inLibrary = step.kind === 'certificate' && known !== null
    return {
      kind: step.kind,
      name: inLibrary ? pushLabels.knownCertificate(known) : (step.name ?? t('common.none')),
      note: inLibrary
        ? t('bindings.virtualServer.onDevice', { name: step.name })
        : step.note && t(`bindings.virtualServer.notes.${step.note}`),
    }
  })
})
</script>

<template>
  <div class="place">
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
        <span class="place-name">{{ step.name }}</span>
        <span
          v-if="step.note"
          class="place-note"
        >{{ step.note }}</span>
      </li>
    </ol>
    <template v-if="present && present.length > 0">
      <div class="place-title place-title--more">
        {{ t(`bindings.virtualServer.${replacedGroup(option) === null ? 'present' : 'carried'}`) }}
      </div>
      <div
        v-for="member in present"
        :key="String(member.scope.member)"
        class="place-present"
      >
        {{ pushLabels.groupMember(member, certificates) }}
      </div>
    </template>
  </div>
</template>

<style scoped>
.place {
  margin-bottom: var(--space-3);
  padding: var(--space-3) var(--space-4);
  background: var(--bg-200);
  border: 1px solid var(--input-border);
  border-radius: var(--radius-md);
}

.place-title {
  margin-bottom: var(--space-2);
  font-weight: 600;
}

.place-title--more {
  margin-top: var(--space-3);
}

.place-present {
  padding: var(--space-1) 0;
  overflow-wrap: anywhere;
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
