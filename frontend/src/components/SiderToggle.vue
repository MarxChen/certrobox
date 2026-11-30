<script setup lang="ts">
/**
 * The side menu toggle (hamburger) at the left of the top bar, before the logo, so it stays in
 * one place whatever the page length. On wide screens the choice is saved to the account
 * (preferences.sidebar_collapsed); on narrow screens it only applies until the next page.
 */
import { Menu2 } from '@vicons/tabler'
import { NButton, NIcon } from 'naive-ui'
import { computed } from 'vue'
import { useI18n } from 'vue-i18n'

import { usePreferenceActions } from '@/composables/usePreferenceActions'

import { NARROW_SCREEN_QUERY } from './layout'
import ToolbarTooltip from './ToolbarTooltip.vue'

const props = defineProps<{ collapsed: boolean; controls: string }>()
const emit = defineEmits<{ 'update:collapsed': [value: boolean] }>()

const { t } = useI18n()
const actions = usePreferenceActions()

const label = computed(() => (props.collapsed ? t('nav.expandSider') : t('nav.collapseSider')))

function toggle(): void {
  const next = !props.collapsed
  emit('update:collapsed', next)
  if (!window.matchMedia(NARROW_SCREEN_QUERY).matches) actions.setSidebarCollapsed(next)
}
</script>

<template>
  <toolbar-tooltip :label="label">
    <!-- Whitelisted outline-less top-bar button (pages.spec.ts BUTTON_EXCEPTIONS). -->
    <n-button
      quaternary
      circle
      class="crx-toolbar-button app-nav-toggle"
      :aria-label="label"
      :aria-expanded="!collapsed"
      :aria-controls="controls"
      data-testid="sider-toggle"
      @click="toggle"
    >
      <template #icon>
        <n-icon :component="Menu2" />
      </template>
    </n-button>
  </toolbar-tooltip>
</template>
