<script setup lang="ts">
/**
 * Renderless helper inside <VueFlow> (M5 WP-2d, F-2): once the cards are drawn it reports their
 * heights, so the canvas stacks them again without overlap, then fits the view to the new
 * layout. Reports only when a height changed, so stacking again does not loop.
 */
import { useVueFlow } from '@xyflow/vue'
import { nextTick } from 'vue'

import { FIT_PADDING, measuredHeights } from '@/composables/topology'

const props = defineProps<{ heights: ReadonlyMap<string, number> }>()
const emit = defineEmits<{ measured: [heights: Map<string, number>] }>()

const flow = useVueFlow()

flow.onNodesInitialized((drawn) => {
  const measured = measuredHeights(drawn)
  const changed = [...measured].some(([id, h]) => props.heights.get(id) !== h)
  if (!changed) return
  emit('measured', measured)
  void nextTick(() =>
    requestAnimationFrame(() => {
      void flow.fitView({ padding: FIT_PADDING, maxZoom: 1 })
    }),
  )
})
</script>

<template>
  <span hidden />
</template>
