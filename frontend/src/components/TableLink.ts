import { NButton } from 'naive-ui'
import { h, type VNode } from 'vue'
import { RouterLink, type RouteLocationRaw } from 'vue-router'

/** A router link styled like the rest of Naive UI, for use in data table render functions. */
export function tableLink(to: RouteLocationRaw, text: string): VNode {
  return h(RouterLink, { to, custom: true }, {
    default: ({ href, navigate }: { href: string; navigate: (e?: MouseEvent) => void }) =>
      h(
        NButton,
        { text: true, type: 'primary', tag: 'a', href, onClick: navigate },
        () => text,
      ),
  })
}
