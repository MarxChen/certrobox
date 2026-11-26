<script setup lang="ts">
/**
 * KPI tile: glass panel with the brand gradient top line (docs/ui/components/KpiTile.md).
 * With `to`, the whole tile is a link to the filtered list.
 */
import { RouterLink, type RouteLocationRaw } from 'vue-router'

import type { KpiTone } from './status'

defineProps<{
  label: string
  /** Small English caption next to a Chinese label (HUD style). */
  caption?: string
  value?: string | number
  meta?: string
  tone?: KpiTone
  to?: RouteLocationRaw
}>()
</script>

<template>
  <component
    :is="to ? RouterLink : 'div'"
    :to="to"
    class="crx-glass crx-kpi kpi"
    :class="{ 'kpi--link': to }"
  >
    <div class="kpi__label">
      <span class="crx-label">{{ label }}</span>
      <span
        v-if="caption"
        class="crx-label kpi__caption"
      >{{ caption }}</span>
    </div>
    <div
      class="crx-kpi__value"
      :class="tone ? `crx-kpi__value--${tone}` : undefined"
    >
      <slot name="value">
        {{ value }}
      </slot>
    </div>
    <div
      v-if="meta || $slots.meta"
      class="crx-kpi__meta"
    >
      <slot name="meta">
        {{ meta }}
      </slot>
    </div>
  </component>
</template>

<style scoped>
.kpi {
  display: block;
  color: inherit;
  text-decoration: none;
}

.kpi__label {
  display: flex;
  align-items: baseline;
  gap: var(--space-2);
}

.kpi__caption {
  color: var(--ink-faint);
}

.kpi--link:hover {
  border-color: var(--accent);
}

.crx-kpi__value {
  overflow: hidden;
  text-overflow: ellipsis;
  white-space: nowrap;
}
</style>
