<script setup lang="ts">
/**
 * The read-only topology canvas (UI v2 WP-4, DS TopologyCanvas.md) on Vue Flow (`@xyflow/vue`,
 * MIT; approved 2026-12-13). Dotted grid, three columns with title pills, node cards, smooth
 * lines, zoom controls bottom left and, for more than 10 cards, a minimap bottom right. Dragging
 * pans; nodes can be dragged but their positions are not kept, and nothing can be connected or
 * deleted. A plain wheel scrolls the page and never zooms; zoom is Ctrl + wheel, a trackpad
 * pinch or the +/- controls (WHEEL_ZOOM in composables/topology.ts).
 */
import { MiniMap, VueFlow, type Edge, type Node } from '@xyflow/vue'
import '@xyflow/vue/dist/base.css'
import { computed, ref } from 'vue'
import { useI18n } from 'vue-i18n'

import TopologyAutoLayout from '@/components/topology/TopologyAutoLayout.vue'
import TopologyControls from '@/components/topology/TopologyControls.vue'
import TopologyNodeCard from '@/components/topology/TopologyNodeCard.vue'
import {
  edgeClass,
  FIT_PADDING,
  NODE_WIDTH,
  restack,
  showMinimap,
  type TopologyColumn,
  WHEEL_ZOOM,
  type TopologyGraph,
  type TopologyNode,
} from '@/composables/topology'
import { usePreferencesStore } from '@/stores/preferences'

const props = defineProps<{
  graph: TopologyGraph
  /** Fill the card's height (enlarged view) instead of the fixed 600px. */
  fill?: boolean
}>()

const { t } = useI18n()
const prefs = usePreferencesStore()

type CardNode = Node<{ node: TopologyNode }, 'card'>
type TitleNode = Node<{ column: TopologyColumn }, 'title'>

// Cards are first placed with estimated heights, then stacked again with the heights they were
// drawn at, so a card whose title wraps never covers the next one (M5 WP-2d, F-2).
const heights = ref<Map<string, number>>(new Map())
const layout = computed(() => restack(props.graph, heights.value))

function onMeasured(measured: Map<string, number>): void {
  heights.value = new Map([...heights.value, ...measured])
}

const nodes = computed<(CardNode | TitleNode)[]>(() => [
  ...layout.value.columns.map(
    (column, index): TitleNode => ({
      id: `column:${index}`,
      type: 'title',
      position: { x: column.x, y: column.y },
      data: { column },
      draggable: false,
      selectable: false,
      focusable: false,
      width: column.width,
    }),
  ),
  ...layout.value.nodes.map(
    (node): CardNode => ({
      id: node.id,
      type: 'card',
      position: { x: node.x, y: node.y },
      data: { node },
      width: NODE_WIDTH[node.kind],
    }),
  ),
])

const edges = computed<Edge[]>(() =>
  props.graph.edges.map((edge) => ({
    id: edge.id,
    source: edge.source,
    target: edge.target,
    type: 'default',
    class: edgeClass(edge.level),
    selectable: false,
    focusable: false,
  })),
)

function columnTitle(column: TopologyColumn): string {
  return t(`topology.columns.${column.kind}`, { n: column.count })
}

const minimap = computed(() => showMinimap(props.graph))

function minimapClass(node: Node): string {
  return node.type === 'card' ? 'topology-minimap-node' : 'topology-minimap-hidden'
}
</script>

<template>
  <div
    class="crx-canvas topology-canvas"
    :class="{ 'topology-canvas--fill': fill }"
    role="region"
    :aria-label="t('topology.canvasLabel')"
  >
    <vue-flow
      :nodes="nodes"
      :edges="edges"
      :nodes-connectable="false"
      :edges-reconnectable="false"
      :delete-key-code="null"
      :selection-key-code="null"
      :multi-selection-key-code="null"
      :zoom-on-double-click="false"
      v-bind="WHEEL_ZOOM"
      :min-zoom="0.2"
      :max-zoom="2"
      :fit-view="prefs.topologyZoom === 'fit'"
      :fit-view-options="{ padding: FIT_PADDING, maxZoom: 1 }"
      :force-color-mode="prefs.resolvedTheme"
      attribution-position="top-right"
    >
      <topology-auto-layout
        :heights="heights"
        @measured="onMeasured"
      />
      <template #node-card="{ data, selected }">
        <topology-node-card
          :node="data.node"
          :selected="selected"
        />
      </template>
      <template #node-title="{ data }">
        <div class="title-pill">
          <span class="crx-canvas__column-title">{{ columnTitle(data.column) }}</span>
        </div>
      </template>
      <topology-controls />
      <mini-map
        v-if="minimap"
        position="bottom-right"
        class="crx-canvas__minimap topology-minimap"
        :node-class-name="minimapClass"
        :node-border-radius="8"
        :width="160"
        :height="100"
        :aria-label="t('topology.minimap')"
      />
    </vue-flow>
  </div>
</template>

<style scoped>
.topology-canvas {
  height: 600px;
  /* Lines (DS: 1.5px input-border; failed and rolled back paths in their status color). */
  --xy-edge-stroke: var(--input-border);
  --xy-edge-stroke-width: 1.5;
  --xy-edge-stroke-selected: var(--input-border);
  --xy-background-color: transparent;
  --xy-minimap-background-color: var(--bg-100);
  --xy-minimap-mask-background-color: color-mix(in srgb, var(--bg-300) 60%, transparent);
  --xy-minimap-node-background-color: var(--bg-200);
  --xy-attribution-background-color: transparent;
}

/* Enlarged view (stores/canvasFocus.ts): the canvas takes the height its card gives it. */
.topology-canvas--fill {
  flex: 1;
  height: auto;
  min-height: 0;
}

.topology-canvas :deep(.vue-flow__edge.crx-canvas__edge--failed) {
  --xy-edge-stroke: var(--status-critical);
}

.topology-canvas :deep(.vue-flow__edge.crx-canvas__edge--rolled-back) {
  --xy-edge-stroke: var(--status-expired);
}

/* The cards draw themselves (.crx-node); Vue Flow only positions them. */
.topology-canvas :deep(.vue-flow__node) {
  padding: 0;
  border: 0;
  background: transparent;
  box-shadow: none;
}

.topology-canvas :deep(.vue-flow__node-title) {
  cursor: default;
}

.title-pill {
  display: flex;
  justify-content: center;
}

.topology-minimap :deep(.topology-minimap-hidden) {
  display: none;
}

.topology-minimap :deep(.topology-minimap-node) {
  fill: var(--accent);
  opacity: 0.6;
}

@media print {
  .topology-canvas {
    display: none;
  }
}
</style>
