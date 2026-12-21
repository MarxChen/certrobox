import { defineStore } from 'pinia'
import { computed, ref } from 'vue'

/**
 * "Enlarged view" of the topology canvas (M5 WP-2d follow-up, owner request 2026-12-21): while
 * active, the side menu shows icons only and the canvas fills the window below the top bar. The
 * menu is narrowed for the view only; the account's saved choice (preferences.sidebar_collapsed)
 * is not touched, so leaving the view brings the menu back as it was. Leaving the page, Esc or
 * the menu toggle ends it.
 */
export const useCanvasFocusStore = defineStore('canvasFocus', () => {
  const active = ref(false)

  function enter(): void {
    active.value = true
  }

  function exit(): void {
    active.value = false
  }

  function toggle(): void {
    active.value = !active.value
  }

  return { active: computed(() => active.value), enter, exit, toggle }
})

/** The side menu as drawn: narrowed by the enlarged view without changing the menu's own state. */
export function siderCollapsed(collapsed: boolean, focused: boolean): boolean {
  return collapsed || focused
}
