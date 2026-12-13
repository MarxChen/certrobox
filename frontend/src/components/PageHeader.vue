<script setup lang="ts">
/**
 * Page title and its toolbar (docs/ui AppShell.md, Toolbar.md) on one row: the title
 * (`display`) sits in a fixed-width slot and the page's actions start right after it, so the
 * first button is at the same place on every page (owner's request 2026-12-13). A title longer
 * than the slot pushes the buttons along; on a narrow screen the buttons wrap below.
 */
defineProps<{ title: string }>()
</script>

<template>
  <header class="page-header">
    <h1 class="crx-page-title">
      {{ title }}
    </h1>
    <div
      v-if="$slots.default"
      class="crx-toolbar"
      data-testid="page-toolbar"
    >
      <slot />
    </div>
  </header>
</template>

<style scoped>
.page-header {
  display: flex;
  flex-wrap: wrap;
  align-items: center;
  column-gap: var(--space-5);
  row-gap: var(--space-2);
  margin-bottom: var(--space-4);
}

.page-header .crx-page-title {
  /* The anchor (app.css --crx-action-start) minus the gap. */
  min-width: calc(var(--crx-action-start) - var(--space-5));
  margin: 0;
}

.page-header .crx-toolbar {
  margin: 0;
}
</style>
