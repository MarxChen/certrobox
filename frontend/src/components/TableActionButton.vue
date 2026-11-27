<script setup lang="ts">
/**
 * The one style for action buttons inside table rows (docs/decisions.md, M1d「表格內的操作按鈕」):
 * tiny outlined buttons; ordinary actions (copy, edit, unlock, set default…) in the accent
 * color, destructive ones (delete, remove) in status-critical. Tiny keeps the row height.
 * Use `tableButton()` from render functions.
 */
import { NButton } from 'naive-ui'
import { computed } from 'vue'

import { usePreferencesStore } from '@/stores/preferences'
import { themeTokens } from '@/theme/tokens'

const props = defineProps<{ danger?: boolean; disabled?: boolean }>()

const prefs = usePreferencesStore()
// Naive UI derives hover / pressed shades from a real color value, not a CSS variable.
const color = computed(() => {
  const c = themeTokens[prefs.resolvedTheme]
  return props.danger ? c['status-critical'] : c.accent
})
</script>

<template>
  <n-button
    size="tiny"
    ghost
    :color="color"
    :disabled="disabled"
    class="crx-table-action"
    :class="{ 'crx-table-action--danger': danger }"
  >
    <slot />
  </n-button>
</template>
