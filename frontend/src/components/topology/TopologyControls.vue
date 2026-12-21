<script setup lang="ts">
/**
 * Zoom controls of the topology canvas (DS TopologyCanvas.md: −, percentage, +, fit, enlarge,
 * how it opens), bottom left. Must sit inside <VueFlow>, whose instance it drives.
 *
 * - The percentage can be typed (M5 WP-2f K-1): Enter or leaving the field applies it, kept
 *   within the canvas's own limits (20–200%).
 * - "Default" (M5 WP-2g G-1; replaces WP-2f's "opens at" 75% / 100%) shows the account's
 *   preference `topology_zoom`. Its menu (M5 WP-2h H-2, `defaultZoomMenu`): save the current
 *   zoom as the default, go back to the saved default (view only), and, while the default is a
 *   percentage, reset it to "fit". A saved percentage opens centred. "Fit" always fits and
 *   changes no setting.
 * - "Enlarge" (M5 WP-2d follow-up; replaces the browser full screen of WP-2d, which was not what
 *   the owner wanted) narrows the side menu to icons and lets the canvas fill the window below
 *   the top bar (stores/canvasFocus.ts); the same button or Esc restores. The view is shown
 *   again once the new size is laid out, and again after the side menu's 0.2s width transition.
 */
import { ArrowsMaximize, ArrowsMinimize, ChevronDown, Minus, Plus } from '@vicons/tabler'
import { Panel, useVueFlow, useVueFlowStore } from '@xyflow/vue'
import { NDropdown, NIcon, NInputNumber, type DropdownOption } from 'naive-ui'
import { computed, nextTick, onBeforeUnmount, onMounted, watch } from 'vue'
import { useI18n } from 'vue-i18n'

import ActionButton from '@/components/ActionButton.vue'
import { useTopologyOpening } from '@/components/topology/useTopologyOpening'
import {
  clampPercent,
  defaultZoomMenu,
  FIT_PADDING,
  ZOOM_PERCENT,
  type DefaultZoomAction,
} from '@/composables/topology'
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
const savedZoomText = computed(() =>
  prefs.topologyZoom === 'fit' ? t('topology.defaultZoom.fit') : `${prefs.topologyZoom}%`,
)
const defaultLabel = computed(() => t('topology.defaultZoom.label', { zoom: savedZoomText.value }))
const defaultOptions = computed<DropdownOption[]>(() =>
  defaultZoomMenu(prefs.topologyZoom, percent.value).map(({ key, disabled }) => ({
    key,
    disabled,
    label:
      key === 'current'
        ? t('topology.defaultZoom.setCurrent', { n: percent.value })
        : key === 'default'
          ? t('topology.defaultZoom.backToDefault', { zoom: savedZoomText.value })
          : t('topology.defaultZoom.reset'),
  })),
)

let settle = 0

function fit(): void {
  void flow.fitView({ padding: FIT_PADDING, maxZoom: 1 })
}

function typed(value: number | null): void {
  if (value === null) return
  void flow.zoomTo(clampPercent(value) / 100)
}

/**
 * Saving the current zoom leaves the view as it is; going back shows the saved default without
 * changing it; resetting makes "fit" the default and fits now.
 */
function chooseDefault(key: string | number): void {
  const action = key as DefaultZoomAction
  if (action === 'current') {
    void prefs.setTopologyZoom(clampPercent(percent.value))
  } else if (action === 'default') {
    open()
  } else {
    void prefs.setTopologyZoom('fit')
    fit()
  }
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
    <n-dropdown
      trigger="click"
      placement="top-start"
      :options="defaultOptions"
      @select="chooseDefault"
    >
      <action-button
        size="small"
        tone="ink"
        data-testid="topology-default-zoom"
      >
        {{ defaultLabel }}
        <n-icon
          :component="ChevronDown"
          class="chevron"
        />
      </action-button>
    </n-dropdown>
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

.chevron {
  margin-left: var(--space-1);
}
</style>
