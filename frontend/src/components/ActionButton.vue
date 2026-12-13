<script setup lang="ts">
/**
 * The one style for every button that is not a solid primary button or a real text link
 * (docs/decisions.md「全站按鈕樣式」): an outlined button, accent outline and text for ordinary
 * actions, `danger` for destructive ones (delete, remove; DS v2 Button.md). Inside table rows
 * (`tone="ink"`, TableActionButton) ordinary actions are `ink` instead of accent (Button.md
 * 表格內按鈕, W3-Q3). Other attributes (loading, disabled, block, attr-type, aria-label,
 * slots) pass through to the Naive UI button.
 *
 * Checked by pages.spec.ts: no other `<n-button>` may be outline-less.
 */
import { NButton } from 'naive-ui'
import { computed } from 'vue'

import { usePreferencesStore } from '@/stores/preferences'
import { themeTokens } from '@/theme/tokens'

const props = withDefaults(
  defineProps<{
    danger?: boolean
    size?: 'tiny' | 'small' | 'medium' | 'large'
    tone?: 'accent' | 'ink'
  }>(),
  { danger: false, size: 'medium', tone: 'accent' },
)

const prefs = usePreferencesStore()
// Naive UI derives hover / pressed shades from a real color value, not a CSS variable.
const color = computed(() => {
  const c = themeTokens[prefs.resolvedTheme]
  if (props.danger) return c.danger
  return props.tone === 'ink' ? c.ink : c.accent
})
</script>

<template>
  <n-button
    :size="size"
    ghost
    :color="color"
    class="crx-action-button"
    :class="{ 'crx-action-button--danger': danger }"
  >
    <template
      v-if="$slots.icon"
      #icon
    >
      <slot name="icon" />
    </template>
    <slot />
  </n-button>
</template>
