<script setup lang="ts">
/**
 * Renderless helper inside <VueFlow> (M5 WP-2d, F-2): once the cards are drawn, and again when a
 * card changes size (a font arriving late, a title wrapping), it reports their heights so the
 * canvas stacks them again without overlap, then fits the view. Vue Flow keeps the measured size
 * on its internal nodes (`getInternalNode(id).measured`); the node objects its events pass carry
 * none (the WP-2d version read those, so it never restacked). Reports only when a height
 * changed, so stacking again does not loop; several size changes in one frame are read once.
 * The view is then shown the way the account's preference says (fit, or 75% / 100% from the top
 * left; M5 WP-2f K-1).
 */
import { useVueFlow } from '@xyflow/vue'
import { nextTick, onBeforeUnmount } from 'vue'

import { useTopologyOpening } from '@/components/topology/useTopologyOpening'
import { heightsChanged, measuredHeights } from '@/composables/topology'

const props = defineProps<{ heights: ReadonlyMap<string, number> }>()
const emit = defineEmits<{ measured: [heights: Map<string, number>] }>()

const flow = useVueFlow()
const open = useTopologyOpening()
let frame = 0

function measure(): void {
  frame = 0
  const drawn = flow.getNodes.value.map((node) => ({
    id: node.id,
    type: node.type,
    measured: flow.getInternalNode(node.id)?.measured,
  }))
  const measured = measuredHeights(drawn)
  if (!heightsChanged(props.heights, measured)) return
  emit('measured', measured)
  void nextTick(() => requestAnimationFrame(open))
}

function schedule(): void {
  if (frame === 0) frame = requestAnimationFrame(measure)
}

flow.onNodesInitialized(schedule)
flow.onNodesChange((changes) => {
  if (changes.getByType('dimensions').length > 0) schedule()
})

onBeforeUnmount(() => {
  if (frame !== 0) cancelAnimationFrame(frame)
})
</script>

<template>
  <span hidden />
</template>
