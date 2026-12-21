import { useVueFlow, useVueFlowStore } from '@xyflow/vue'

import { FIT_PADDING, NODE_HEIGHT, openingViewport, type Box } from '@/composables/topology'
import { usePreferencesStore } from '@/stores/preferences'

/**
 * Shows the drawing the way the account's preference says: fitted to the view, or at the saved
 * percentage, centred (M5 WP-2g G-1; WP-2f opened fixed zooms from the top left). Used when the
 * cards are first laid out, when they are stacked again, and when the enlarged view starts or
 * ends. The "fit" button always fits. Must be called inside <VueFlow>.
 */
export function useTopologyOpening(): () => void {
  const flow = useVueFlow()
  const store = useVueFlowStore()
  const prefs = usePreferencesStore()

  function boxes(): Box[] {
    return flow.getNodes.value.map((node) => {
      const measured = flow.getInternalNode(node.id)?.measured
      return {
        x: node.position.x,
        y: node.position.y,
        width: measured?.width ?? Number(node.width ?? 0),
        height: measured?.height ?? NODE_HEIGHT.service,
      }
    })
  }

  return () => {
    const viewport = openingViewport(boxes(), prefs.topologyZoom, store.dimensions)
    if (viewport) void flow.setViewport(viewport)
    else void flow.fitView({ padding: FIT_PADDING, maxZoom: 1 })
  }
}
