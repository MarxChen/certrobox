<script setup lang="ts">
/**
 * Zoom controls of the topology canvas (DS TopologyCanvas.md: −, percentage, +, fit, enlarge,
 * how it opens), bottom left. Must sit inside <VueFlow>, whose instance it drives.
 *
 * - The percentage can be typed (M5 WP-2f K-1): Enter or leaving the field applies it, kept
 *   within the canvas's own limits (20–200%).
 * - "Opens at" (M5 WP-2f K-1) is the account's preference `topology_zoom`: fit (default), 75% or
 *   100% from the top-left corner. Choosing one applies it at once. "Fit" always fits.
 * - "Enlarge" (M5 WP-2d follow-up; replaces the browser full screen of WP-2d, which was not what
 *   the owner wanted) narrows the side menu to icons and lets the canvas fill the window below
 *   the top bar (stores/canvasFocus.ts); the same button or Esc restores. The view is shown
 *   again once the new size is laid out, and again after the side menu's 0.2s width transition.
 */
import { ArrowsMaximize, ArrowsMinimize, Minus, Plus } from '@vicons/tabler'
import { Panel, useVueFlow, useVueFlowStore } from '@xyflow/vue'
import { NIcon, NInputNumber, NSelect } from 'naive-ui'
import { computed, nextTick, onBeforeUnmount, onMounted, watch } from 'vue'
import { useI18n } from 'vue-i18n'

import type { TopologyZoom } from '@/api/auth'
import ActionButton from '@/components/ActionButton.vue'
import { useTopologyOpening } from '@/components/topology/useTopologyOpening'
import { clampPercent, FIT_PADDING, TOPOLOGY_ZOOMS, ZOOM_PERCENT } from '@/composables/topology'
import { useCanvasFocusStore } from '@/stores/canvasFocus'
import { usePreferencesStore } from '@/stores/preferences'

/** The side menu's width transition (App.vue `.app-sider`), plus a little margin. */
const SIDER_SETTLE_MS = 260

const { t } = useI18n()
const flow = useVueFlow()
const store = useVueFlowStore()
const focus = useCanvasFocusStore()
const prefs = usePreferencesStore()
const open = useTopologyOpening()

const percent = computed(() => Math.round((store.transform[2] ?? 1) * 100))
const enlargeLabel = computed(() =>
  focus.active ? t('topology.restoreView') : t('topology.enlargeView'),
)
const openingOptions = computed(() =>
  TOPOLOGY_ZOOMS.map((value) => ({ value, label: t(`topology.opening.${value}`) })),
)

let settle = 0

function fit(): void {
  void flow.fitView({ padding: FIT_PADDING, maxZoom: 1 })
}

function typed(value: number | null): void {
  if (value === null) return
  void flow.zoomTo(clampPercent(value) / 100)
}

function chooseOpening(value: TopologyZoom): void {
  void prefs.setTopologyZoom(value)
  open()
}

watch(
  () => focus.active,
  () => {
    void nextTick(() => requestAnimationFrame(open))
    window.clearTimeout(settle)
    settle = window.setTimeout(open, SIDER_SETTLE_MS)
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
    <n-input-number
      class="percent nodrag"
      size="small"
      :value="percent"
      :min="ZOOM_PERCENT.min"
      :max="ZOOM_PERCENT.max"
      :show-button="false"
      :update-value-on-input="false"
      :aria-label="t('topology.zoom', { n: percent })"
      data-testid="topology-zoom-percent"
      @update:value="typed"
    >
      <template #suffix>
        %
      </template>
    </n-input-number>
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
    <label class="opening">
      <span>{{ t('topology.opening.label') }}</span>
      <n-select
        class="opening-select nodrag"
        size="small"
        :value="prefs.topologyZoom"
        :options="openingOptions"
        :consistent-menu-width="false"
        data-testid="topology-opening"
        @update:value="chooseOpening"
      />
    </label>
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
  width: 5.5em;
}

.percent :deep(input) {
  text-align: right;
}

.opening {
  display: flex;
  align-items: center;
  gap: var(--space-1);
  font-size: var(--type-caption-size);
  color: var(--ink-muted);
  white-space: nowrap;
}

.opening-select {
  width: 8.5em;
}
</style>
