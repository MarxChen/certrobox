<script setup lang="ts">
/**
 * Page title and its toolbar (docs/ui AppShell.md, Toolbar.md): the title (`display`) above
 * the card, then the page's actions in a row that always starts at the left, so on a wide
 * screen they stay next to the side menu.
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
