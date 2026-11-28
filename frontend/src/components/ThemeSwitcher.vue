<script setup lang="ts">
/** Theme switch: follow system / dark / light. Used in the top bar and on the login page. */
import { DeviceDesktop, Moon, Sun } from '@vicons/tabler'
import { NButton, NDropdown, NIcon, type DropdownOption } from 'naive-ui'
import { computed, ref, type Component } from 'vue'
import { useI18n } from 'vue-i18n'

import type { ThemePreference } from '@/api/auth'
import { usePreferenceActions } from '@/composables/usePreferenceActions'
import { THEME_PREFERENCES, usePreferencesStore } from '@/stores/preferences'

import { renderIcon } from './icons'
import ToolbarTooltip from './ToolbarTooltip.vue'

const ICONS: Record<ThemePreference, Component> = {
  system: DeviceDesktop,
  dark: Moon,
  light: Sun,
}

const { t } = useI18n()
const prefs = usePreferencesStore()
const actions = usePreferenceActions()

const options = computed<DropdownOption[]>(() =>
  THEME_PREFERENCES.map((key) => ({
    key,
    label: t(`theme.${key}`),
    icon: renderIcon(ICONS[key]),
    props: { 'aria-checked': prefs.theme === key, role: 'menuitemradio' },
  })),
)

const ariaLabel = computed(() => `${t('theme.label')}: ${t(`theme.${prefs.theme}`)}`)
const open = ref(false)

function select(key: string | number): void {
  const value = THEME_PREFERENCES.find((p) => p === key)
  if (value) actions.setTheme(value)
}
</script>

<template>
  <toolbar-tooltip
    :label="t('theme.switch')"
    :disabled="open"
  >
    <n-dropdown
      trigger="click"
      :options="options"
      :value="prefs.theme"
      @select="select"
      @update:show="(v: boolean) => (open = v)"
    >
      <!-- Whitelisted outline-less top-bar button (pages.spec.ts BUTTON_EXCEPTIONS). -->
      <n-button
        quaternary
        circle
        class="crx-toolbar-button"
        :aria-label="ariaLabel"
      >
        <template #icon>
          <n-icon :component="ICONS[prefs.theme]" />
        </template>
      </n-button>
    </n-dropdown>
  </toolbar-tooltip>
</template>
