<script setup lang="ts">
/**
 * KPI tile (docs/ui/components/KpiTile.md): a card with the label (and an optional caption)
 * on top, then a 44px round icon beside the large number, and one line of meta below. A
 * warning tone colors the icon and the number. With `to`, the whole tile is a link to the
 * filtered list.
 */
import { NIcon } from 'naive-ui'
import type { Component } from 'vue'
import { RouterLink, type RouteLocationRaw } from 'vue-router'

import type { KpiTone } from './status'

defineProps<{
  label: string
  /** Small caption next to the label. */
  caption?: string
  value?: string | number
  meta?: string
  tone?: KpiTone
  icon?: Component
  to?: RouteLocationRaw
}>()
</script>

<template>
  <component
    :is="to ? RouterLink : 'div'"
    :to="to"
    class="crx-card crx-kpi kpi"
    :class="[tone ? `crx-kpi--${tone}` : undefined, { 'kpi--link': to }]"
  >
    <div class="crx-kpi__head">
      <span class="crx-label">{{ label }}</span>
      <span
        v-if="caption"
        class="kpi__caption"
      >{{ caption }}</span>
    </div>
    <span
      v-if="icon"
      class="crx-kpi__icon"
      aria-hidden="true"
    >
      <n-icon
        :size="22"
        :component="icon"
      />
    </span>
    <div
      class="kpi__body"
      :class="{ 'kpi__body--wide': !icon }"
    >
      <div class="crx-kpi__value">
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
    </div>
  </component>
</template>

<style scoped>
.kpi {
  color: inherit;
  text-decoration: none;
}

.kpi__caption {
  font-size: var(--type-caption-size);
  line-height: var(--type-caption-line);
  color: var(--ink-faint);
}

.kpi__body {
  display: flex;
  flex-direction: column;
  gap: var(--space-1);
  min-width: 0;
}

/* Without an icon, the number takes the whole row. */
.kpi__body--wide {
  grid-column: 1 / -1;
}

.kpi--link:hover,
.kpi--link:focus-visible {
  box-shadow:
    0 0 0 1px var(--accent),
    var(--shadow-card);
}

.kpi--link:focus-visible {
  outline: 2px solid var(--focus-ring);
  outline-offset: 2px;
}

.crx-kpi__value {
  overflow: hidden;
  text-overflow: ellipsis;
  white-space: nowrap;
}
</style>
