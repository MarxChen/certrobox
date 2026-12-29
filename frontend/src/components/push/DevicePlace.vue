<script setup lang="ts">
/**
 * Where on a FortiADC a certificate is, as a stair of steps (M5 WP-4b S-2): virtual server ->
 * client SSL profile -> certificate group -> member -> certificate. Shown when a binding is added
 * and, since M5 WP-4m2, when it is changed.
 */
import { computed } from 'vue'
import { useI18n } from 'vue-i18n'

import type { KnownCertificate, ScopeOption } from '@/api/targets'
import { placeSteps } from '@/composables/targets'
import { usePushLabels } from '@/composables/usePushLabels'
import { knownCertificate } from '@/composables/virtualServers'

const props = defineProps<{
  /** The virtual server, as `used_by` names it. */
  server: string
  /** The member in the last read. */
  option: ScopeOption
  /** The certificates of the read that are in the library. */
  certificates: readonly KnownCertificate[]
}>()

const { t } = useI18n()
const pushLabels = usePushLabels()

const steps = computed(() => {
  const known = knownCertificate(props.option, props.certificates)
  return placeSteps(props.server, props.option).map((step) => {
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
