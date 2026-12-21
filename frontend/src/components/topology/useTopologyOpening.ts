import { useVueFlow } from '@xyflow/vue'

import { FIT_PADDING, openingViewport } from '@/composables/topology'
import { usePreferencesStore } from '@/stores/preferences'

/**
 * Shows the drawing the way the account's preference says (M5 WP-2f K-1): fitted to the view, or
 * at 75% / 100% from the top-left corner. Used when the cards are first laid out, when they are
 * stacked again, and when the enlarged view starts or ends. The "fit" button always fits. Must be
 * called inside <VueFlow>.
 */
export function useTopologyOpening(): () => void {
  const flow = useVueFlow()
  const prefs = usePreferencesStore()
  return () => {
    const viewport = openingViewport(
      flow.getNodes.value.map((node) => node.position),
      prefs.topologyZoom,
    )
    if (viewport) void flow.setViewport(viewport)
    else void flow.fitView({ padding: FIT_PADDING, maxZoom: 1 })
  }
}
