/**
 * Runtime state behind the breadcrumb (router/breadcrumbs.ts has the static hierarchy):
 *
 * - `labels`: dynamic names of the levels on screen (a customer, an account), supplied by the
 *   pages once loaded; cleared whenever the path changes, so a name never outlives its page.
 * - `lastLocation`: the last full URL seen for each route, so "back up one level" returns to
 *   the list as it was left: filters, page (both in the URL query) and scroll position.
 * - `scroll`: scroll offset of the content area per full URL, saved when leaving it.
 *
 * In memory only: a reload starts from the URL itself.
 */

import { defineStore } from 'pinia'
import { onMounted, ref, watch } from 'vue'
import { useRoute } from 'vue-router'

/** Scroll positions kept (oldest dropped first). */
const MAX_SCROLL_ENTRIES = 50

export const useBreadcrumbStore = defineStore('breadcrumbs', () => {
  const labels = ref<Record<string, string>>({})
  const lastLocation = ref<Record<string, string>>({})
  const scroll = new Map<string, number>()

  function setLabel(routeName: string, label: string | null): void {
    const next = { ...labels.value }
    if (label) next[routeName] = label
    else delete next[routeName]
    labels.value = next
  }

  function clearLabels(): void {
    labels.value = {}
  }

  function remember(routeName: string, fullPath: string): void {
    if (lastLocation.value[routeName] !== fullPath) {
      lastLocation.value = { ...lastLocation.value, [routeName]: fullPath }
    }
  }

  function saveScroll(fullPath: string, top: number): void {
    scroll.delete(fullPath)
    scroll.set(fullPath, top)
    if (scroll.size > MAX_SCROLL_ENTRIES) {
      const oldest = scroll.keys().next().value
      if (oldest !== undefined) scroll.delete(oldest)
    }
  }

  function scrollOf(fullPath: string): number | undefined {
    return scroll.get(fullPath)
  }

  return { labels, lastLocation, setLabel, clearLabels, remember, saveScroll, scrollOf }
})

/**
 * Supply the breadcrumb label of the current page (or of `routeName`, for an ancestor level)
 * from a getter; null / empty falls back to the route's `meta.title`.
 */
export function useBreadcrumbLabel(
  getter: () => string | null | undefined,
  routeName?: string,
): void {
  const store = useBreadcrumbStore()
  const route = useRoute()
  const name = routeName ?? String(route.name ?? '')
  // Set after mount: the app shell clears the labels when the path changes, before the new
  // page is created, so a label set here is never wiped by that.
  onMounted(() => {
    watch(getter, (label) => store.setLabel(name, label ?? null), { immediate: true })
  })
}
