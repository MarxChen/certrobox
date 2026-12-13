<script setup lang="ts">
/**
 * Zoom controls of the topology canvas (DS TopologyCanvas.md: −, percentage, +, fit), bottom
 * left. Must sit inside <VueFlow>, whose instance it drives.
 */
import { Minus, Plus } from '@vicons/tabler'
import { Panel, useVueFlow, useVueFlowStore } from '@xyflow/vue'
import { NIcon } from 'naive-ui'
import { computed } from 'vue'
import { useI18n } from 'vue-i18n'

import ActionButton from '@/components/ActionButton.vue'
import { FIT_PADDING } from '@/composables/topology'

const { t } = useI18n()
const flow = useVueFlow()
const store = useVueFlowStore()

const percent = computed(() => Math.round((store.transform[2] ?? 1) * 100))
</script>

<template>
  <panel
    position="bottom-left"
    class="crx-canvas__controls topology-controls"
  >
    <action-button
      size="small"
      tone="ink"
      :aria-label="t('topology.zoomOut')"
      @click="flow.zoomOut()"
    >
      <template #icon>
        <n-icon :component="Minus" />
      </template>
    </action-button>
    <span
      class="percent"
      aria-live="polite"
      :aria-label="t('topology.zoom', { n: percent })"
    >{{ percent }}%</span>
    <action-button
      size="small"
      tone="ink"
      :aria-label="t('topology.zoomIn')"
      @click="flow.zoomIn()"
    >
      <template #icon>
        <n-icon :component="Plus" />
      </template>
    </action-button>
    <action-button
      size="small"
      tone="ink"
      @click="flow.fitView({ padding: FIT_PADDING, maxZoom: 1 })"
    >
      {{ t('topology.fit') }}
    </action-button>
  </panel>
</template>

<style scoped>
.topology-controls {
  display: flex;
  align-items: center;
  gap: var(--space-2);
  padding: var(--space-2);
}

.percent {
  min-width: 3.5em;
  text-align: center;
  font-size: var(--type-caption-size);
  color: var(--ink-muted);
}
</style>
