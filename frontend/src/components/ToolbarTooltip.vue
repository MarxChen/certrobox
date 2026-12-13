<script setup lang="ts">
/**
 * Tooltip for the top-bar icon buttons (crx-toolbar-button: side menu toggle, theme switch,
 * notification bell, user menu). These four are the only buttons without an outline (docs/decisions.md
 * 「全站按鈕樣式」), so a tooltip says what they do. The trigger is a wrapping element rather
 * than the button itself, so it also works around a button that is a dropdown's trigger;
 * `disabled` hides the tooltip while that dropdown is open.
 */
import { NTooltip } from 'naive-ui'

defineProps<{ label: string; disabled?: boolean }>()
</script>

<template>
  <n-tooltip
    placement="bottom"
    :disabled="disabled"
  >
    <template #trigger>
      <span class="crx-toolbar-tip">
        <slot />
      </span>
    </template>
    {{ label }}
  </n-tooltip>
</template>

<style>
.crx-toolbar-tip {
  display: inline-flex;
}
</style>
