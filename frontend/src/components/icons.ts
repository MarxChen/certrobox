/**
 * Icons come only from @vicons/tabler (outline, drawn at 1.5px by app.css).
 */
import { NIcon } from 'naive-ui'
import { h, type Component, type VNode } from 'vue'

/** Render function for menu / dropdown option icons. */
export function renderIcon(icon: Component): () => VNode {
  return () => h(NIcon, null, { default: () => h(icon) })
}
