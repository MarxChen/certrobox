<script setup lang="ts">
/**
 * KPI tile (docs/ui/components/KpiTile.md): a card with the label (and an optional caption)
 * on top, then a 44px round icon beside the large number, and one line of meta below. A
 * warning tone colors the icon and the number. With `to`, the whole tile is a link to the
 * filtered list. With `pressed` (true or false), the tile is a toggle button that filters the
 * list on the same page (it emits `click`; the page applies the filter).
 */
import { NIcon } from 'naive-ui'
import { computed, type Component } from 'vue'
import { RouterLink, type RouteLocationRaw } from 'vue-router'

import type { KpiTone } from './status'

const props = withDefaults(
  defineProps<{
    label: string
    /** Small caption next to the label. */
    caption?: string
    value?: string | number
    meta?: string
    tone?: KpiTone
    icon?: Component
    to?: RouteLocationRaw
    /** Set (true / false) to make the tile a filter toggle; leave undefined otherwise. */
    pressed?: boolean
  }>(),
  {
    caption: undefined,
    value: undefined,
    meta: undefined,
    tone: undefined,
    icon: undefined,
    to: undefined,
    pressed: undefined,
  },
)

defineEmits<{ click: [] }>()

const toggle = computed(() => props.pressed !== undefined)
const tag = computed(() => (props.to ? RouterLink : toggle.value ? 'button' : 'div'))
</script>

<template>
  <component
    :is="tag"
    :to="to"
    :type="toggle ? 'button' : undefined"
    :aria-pressed="toggle ? pressed : undefined"
    class="crx-card crx-kpi kpi"
    :class="[
      tone ? `crx-kpi--${tone}` : undefined,
      { 'kpi--link': to || toggle, 'kpi--pressed': pressed },
    ]"
    @click="toggle && $emit('click')"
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

/* As a button: the card look, not the browser's button. */
button.kpi {
  width: 100%;
  border: 0;
  font: inherit;
  text-align: left;
  cursor: pointer;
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

/* The filter this tile applies is on (after the hover rule, so hovering keeps it). */
.kpi--pressed,
.kpi--pressed:hover {
  box-shadow:
    0 0 0 2px var(--accent),
    var(--shadow-card);
}
</style>
