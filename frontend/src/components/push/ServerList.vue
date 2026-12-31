<script setup lang="ts">
/** Virtual servers that change together, one per line (the owner's wording of 2026-12-31, M5
 * WP-4u). With `max`, a longer list ends with how many there are. */
import { computed } from 'vue'
import { useI18n } from 'vue-i18n'

import { serverText } from '@/composables/targets'

const props = defineProps<{ servers: readonly string[]; max?: number }>()

const { t } = useI18n()
const named = computed(() => props.servers.slice(0, props.max ?? props.servers.length))
</script>

<template>
  <ul class="server-list">
    <li
      v-for="server in named"
      :key="server"
    >
      {{ serverText(server) }}
    </li>
    <li v-if="named.length < servers.length">
      {{ t('bindings.virtualServer.inAll', { count: servers.length }) }}
    </li>
  </ul>
</template>

<style scoped>
.server-list {
  margin: 0;
  padding-left: var(--space-4);
  max-height: 40vh;
  overflow-y: auto;
  overflow-wrap: anywhere;
}
</style>
