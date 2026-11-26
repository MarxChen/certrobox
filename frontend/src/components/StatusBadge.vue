<script setup lang="ts">
/**
 * Status badge: shape + color + text together, never color alone
 * (docs/ui/components/StatusBadge.md). Text reads "status · value" when a value is given.
 */
import { computed } from 'vue'

import type { StatusLevel } from './status'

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
  >{{ text }}</span>
</template>
