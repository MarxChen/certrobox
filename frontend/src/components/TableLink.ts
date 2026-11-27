import { h, type VNode } from 'vue'
import { RouterLink, type RouteLocationRaw } from 'vue-router'

/** A router link in the accent color, for use in data table render functions. */
export function tableLink(to: RouteLocationRaw, text: string): VNode {
  return h(RouterLink, { to, class: 'crx-link' }, () => text)
}

/**
 * Same look as `tableLink`, for a cell that opens something on the page (a drawer, a dialog)
 * instead of navigating. A real button, so it is reachable and usable from the keyboard.
 */
export function tableAction(text: string, onClick: () => void): VNode {
  return h('button', { type: 'button', class: 'crx-link crx-link--button', onClick }, text)
}
