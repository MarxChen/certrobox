<script setup lang="ts">
/**
 * A card title with the card's actions right after it (owner's request 2026-12-13), for the
 * `#header` slot of `n-card`. The title sits in a fixed-width slot, so the first button is at
 * the same place on every card; a longer title (an object name) pushes the buttons along, and
 * on a narrow screen they wrap below. Never put buttons in the card's extra slot (far right).
 */
withDefaults(
  defineProps<{
    title: string
    /** Leave the actions out of a printed page (the title stays). */
    noPrint?: boolean
  }>(),
  { noPrint: false },
)
</script>

<template>
  <div class="card-header">
    <span class="card-header__title">{{ title }}</span>
    <div
      v-if="$slots.default"
      class="crx-toolbar card-header__tools"
      :class="{ 'crx-no-print': noPrint }"
      data-testid="card-toolbar"
    >
      <slot />
    </div>
  </div>
</template>

<style scoped>
.card-header {
  display: flex;
  flex-wrap: wrap;
  align-items: center;
  column-gap: var(--space-5);
  row-gap: var(--space-2);
}

.card-header__title {
  /*
   * The anchor (app.css --crx-action-start) minus the card's side padding (Naive UI's 24px,
   * = space-5) and the gap, so card buttons line up with the page buttons.
   */
  min-width: calc(var(--crx-action-start) - 2 * var(--space-5));
  overflow-wrap: anywhere;
}

.card-header__tools {
  margin: 0;
  /* Buttons keep their own size and weight, not the card title's. */
  font-size: var(--type-body-size);
  font-weight: normal;
}
</style>
