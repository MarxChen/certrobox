<script setup lang="ts">
/**
 * Action buttons inside table rows: the shared ActionButton at tiny size, so the row height
 * stays (docs/decisions.md, M1d「表格內的操作按鈕」). Ordinary actions are `ink`, destructive
 * ones `danger` (DS v2 Button.md, W3-Q3). Use `tableButton()` from render functions.
 */
import ActionButton from './ActionButton.vue'

defineProps<{ danger?: boolean; disabled?: boolean }>()
</script>

<template>
  <action-button
    size="tiny"
    tone="ink"
    :danger="danger"
    :disabled="disabled"
    class="crx-table-action"
    :class="{ 'crx-table-action--danger': danger }"
  >
    <slot />
  </action-button>
</template>
