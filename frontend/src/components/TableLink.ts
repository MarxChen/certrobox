import { h, type VNode } from 'vue'
import { RouterLink, type RouteLocationRaw } from 'vue-router'

/** A router link in the accent color, for use in data table render functions. */
export function tableLink(to: RouteLocationRaw, text: string): VNode {
  return h(RouterLink, { to, class: 'crx-link' }, () => text)
}
