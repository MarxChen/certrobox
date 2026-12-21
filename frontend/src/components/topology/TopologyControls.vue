<script setup lang="ts">
/**
 * Zoom controls of the topology canvas (DS TopologyCanvas.md: −, percentage, +, fit, enlarge),
 * bottom left. Must sit inside <VueFlow>, whose instance it drives. "Enlarge" (M5 WP-2d
 * follow-up; replaces the browser full screen of WP-2d, which was not what the owner wanted)
 * narrows the side menu to icons and lets the canvas fill the window below the top bar
 * (stores/canvasFocus.ts); the same button or Esc restores. The view is fitted again once the
 * new size is laid out, and again after the side menu's 0.2s width transition.
 */
import { ArrowsMaximize, ArrowsMinimize, Minus, Plus } from '@vicons/tabler'
import { Panel, useVueFlow, useVueFlowStore } from '@xyflow/vue'
import { NIcon } from 'naive-ui'
import { computed, nextTick, onBeforeUnmount, onMounted, watch } from 'vue'
import { useI18n } from 'vue-i18n'

import ActionButton from '@/components/ActionButton.vue'
import { FIT_PADDING } from '@/composables/topology'
import { useCanvasFocusStore } from '@/stores/canvasFocus'

/** The side menu's width transition (App.vue `.app-sider`), plus a little margin. */
const SIDER_SETTLE_MS = 260

const { t } = useI18n()
const flow = useVueFlow()
const store = useVueFlowStore()
const focus = useCanvasFocusStore()

const percent = computed(() => Math.round((store.transform[2] ?? 1) * 100))
const enlargeLabel = computed(() =>
  focus.active ? t('topology.restoreView') : t('topology.enlargeView'),
)

let settle = 0

function fit(): void {
  void flow.fitView({ padding: FIT_PADDING, maxZoom: 1 })
}

watch(
  () => focus.active,
  () => {
    void nextTick(() => requestAnimationFrame(fit))
    window.clearTimeout(settle)
    settle = window.setTimeout(fit, SIDER_SETTLE_MS)
  },
)

function onKey(event: KeyboardEvent): void {
  if (event.key === 'Escape' && focus.active) focus.exit()
}

onMounted(() => document.addEventListener('keydown', onKey))
onBeforeUnmount(() => {
  document.removeEventListener('keydown', onKey)
  window.clearTimeout(settle)
})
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
      size="small"
      tone="ink"
      :aria-label="enlargeLabel"
      :aria-pressed="focus.active"
      data-testid="topology-enlarge"
      @click="focus.toggle()"
    >
      <template #icon>
        <n-icon :component="focus.active ? ArrowsMinimize : ArrowsMaximize" />
      </template>
      {{ enlargeLabel }}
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
