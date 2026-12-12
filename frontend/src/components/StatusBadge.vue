<script setup lang="ts">
/**
 * Status badge: icon + color + text together, never color alone
 * (docs/ui/components/StatusBadge.md). Text reads "status · value" when a value is given.
 * The icon follows the text color and is hidden from screen readers (the text says it all).
 */
import { NIcon } from 'naive-ui'
import { computed } from 'vue'

import { STATUS_ICONS, type StatusLevel } from './status'

const props = defineProps<{
  status: StatusLevel
  label: string
  value?: string | number
}>()

const text = computed(() =>
  props.value === undefined || props.value === '' ? props.label : `${props.label} · ${props.value}`,
)
</script>

<template>
  <span
    class="crx-status"
    :class="`crx-status--${status}`"
  >
    <n-icon
      class="crx-status__icon"
      :size="14"
      :component="STATUS_ICONS[status]"
      aria-hidden="true"
    />{{ text }}
  </span>
</template>
