<script setup lang="ts">
/**
 * Zoom controls of the topology canvas (DS TopologyCanvas.md: −, percentage, +, fit, full
 * screen), bottom left. Must sit inside <VueFlow>, whose instance it drives. Full screen (M5
 * WP-2d, F-3) uses the browser's Fullscreen API on the canvas region; Esc or the same button
 * leaves it, and the view is fitted again after each change of size.
 */
import { ArrowsMaximize, ArrowsMinimize, Minus, Plus } from '@vicons/tabler'
import { Panel, useVueFlow, useVueFlowStore } from '@xyflow/vue'
import { NIcon } from 'naive-ui'
import { computed, nextTick, onBeforeUnmount, onMounted, ref } from 'vue'
import { useI18n } from 'vue-i18n'

import ActionButton from '@/components/ActionButton.vue'
import { FIT_PADDING, fullscreenRegion } from '@/composables/topology'

const { t } = useI18n()
const flow = useVueFlow()
const store = useVueFlowStore()

const percent = computed(() => Math.round((store.transform[2] ?? 1) * 100))

const region = () => fullscreenRegion(store.vueFlowRef)
const full = ref(false)
// Not every browser (or an iframe without permission) allows full screen: no button then.
const canFullscreen = ref(false)

function fit(): void {
  void flow.fitView({ padding: FIT_PADDING, maxZoom: 1 })
}

async function toggleFullscreen(): Promise<void> {
  if (document.fullscreenElement) {
    await document.exitFullscreen()
    return
  }
  await region()?.requestFullscreen()
}

function onChange(): void {
  const element = region()
  full.value = element !== null && document.fullscreenElement === element
  // Fit once the new size is laid out.
  void nextTick(() => requestAnimationFrame(fit))
}

onMounted(() => {
  canFullscreen.value = document.fullscreenEnabled === true && region() !== null
  document.addEventListener('fullscreenchange', onChange)
})
onBeforeUnmount(() => document.removeEventListener('fullscreenchange', onChange))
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
      @click="fit"
    >
      {{ t('topology.fit') }}
    </action-button>
    <action-button
      v-if="canFullscreen"
      size="small"
      tone="ink"
      :aria-label="full ? t('topology.exitFullscreen') : t('topology.fullscreen')"
      :aria-pressed="full"
      @click="toggleFullscreen"
    >
      <template #icon>
        <n-icon :component="full ? ArrowsMinimize : ArrowsMaximize" />
      </template>
      {{ full ? t('topology.exitFullscreen') : t('topology.fullscreen') }}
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
