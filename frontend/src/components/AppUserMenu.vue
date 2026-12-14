<script setup lang="ts">
/** Top bar user menu (avatar initial + name): my account, table density, sign out. */
import { Check, ChevronDown, Logout, UserCircle } from '@vicons/tabler'
import { NButton, NDropdown, NIcon, type DropdownOption } from 'naive-ui'
import { computed, ref } from 'vue'
import { useI18n } from 'vue-i18n'
import { useRouter } from 'vue-router'

import { usePreferenceActions } from '@/composables/usePreferenceActions'
import { useAuthStore } from '@/stores/auth'
import { TABLE_DENSITIES, usePreferencesStore } from '@/stores/preferences'

import { renderIcon } from './icons'
import ToolbarTooltip from './ToolbarTooltip.vue'

const { t } = useI18n()
const router = useRouter()
const auth = useAuthStore()
const prefs = usePreferencesStore()
const actions = usePreferenceActions()

const name = computed(() => auth.me?.display_name || auth.me?.username || '')
/** First character of the name (a whole code point, so CJK names work), upper-cased. */
const initial = computed(() => (Array.from(name.value)[0] ?? '').toUpperCase())
const open = ref(false)

const options = computed<DropdownOption[]>(() => [
  { key: 'account', label: t('nav.account'), icon: renderIcon(UserCircle) },
  {
    key: 'density',
    type: 'group',
    label: t('density.label'),
    children: TABLE_DENSITIES.map((density) => ({
      key: `density:${density}`,
      label: t(`density.${density}`),
      // A check marks the current choice; the empty slot keeps labels aligned.
      icon: prefs.tableDensity === density ? renderIcon(Check) : () => null,
      props: { role: 'menuitemradio', 'aria-checked': prefs.tableDensity === density },
    })),
  },
  { key: 'divider', type: 'divider' },
  { key: 'logout', label: t('nav.logout'), icon: renderIcon(Logout) },
])

async function select(key: string | number): Promise<void> {
  if (key === 'account') {
    await router.push({ name: 'account' })
  } else if (key === 'logout') {
    await auth.logout()
    await router.replace({ name: 'login' })
  } else {
    const density = TABLE_DENSITIES.find((d) => key === `density:${d}`)
    if (density) actions.setTableDensity(density)
  }
}
</script>

<template>
  <toolbar-tooltip
    :label="t('nav.userMenu')"
    :disabled="open"
  >
    <n-dropdown
      trigger="click"
      placement="bottom-end"
      :options="options"
      @select="select"
      @update:show="(v: boolean) => (open = v)"
    >
      <!-- Whitelisted outline-less top-bar button (pages.spec.ts BUTTON_EXCEPTIONS). -->
      <n-button
        quaternary
        icon-placement="right"
        class="crx-toolbar-button"
        :aria-label="`${t('nav.userMenu')}: ${name}`"
      >
        <template #icon>
          <n-icon :component="ChevronDown" />
        </template>
        <span
          class="crx-avatar user-menu__avatar"
          aria-hidden="true"
          data-testid="user-avatar"
        >{{ initial }}</span>
        <span class="user-menu__name">{{ name }}</span>
      </n-button>
    </n-dropdown>
  </toolbar-tooltip>
</template>

<style scoped>
.user-menu__avatar {
  margin-right: var(--space-2);
}

/*
 * A narrow top bar (App.vue's crx-header container): the avatar alone; the full name stays in
 * the button's accessible name.
 */
@container crx-header (max-width: 600px) {
  .user-menu__avatar {
    margin-right: 0;
  }

  .user-menu__name {
    display: none;
  }
}

/* Narrowest top bar (phones with the icon rail): the avatar without the chevron. */
@container crx-header (max-width: 340px) {
  .crx-toolbar-button :deep(.n-button__icon) {
    display: none;
  }
}
</style>
