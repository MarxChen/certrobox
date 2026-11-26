<script setup lang="ts">
import {
  BuildingSkyscraper,
  Home,
  ListDetails,
  Settings,
  ShieldLock,
  UserCircle,
  Users,
} from '@vicons/tabler'
import {
  NAlert,
  NConfigProvider,
  NDialogProvider,
  NLayout,
  NLayoutContent,
  NLayoutHeader,
  NLayoutSider,
  NMenu,
  NMessageProvider,
  darkTheme,
  dateEnUS,
  dateZhTW,
  enUS,
  zhTW,
  type MenuOption,
} from 'naive-ui'
import { useI18n } from 'vue-i18n'
import { computed, h, ref, watch, type Component } from 'vue'
import { RouterLink, useRoute } from 'vue-router'

import type { Permission } from './auth/permissions'
import AppUserMenu from './components/AppUserMenu.vue'
import BrandMark from './components/BrandMark.vue'
import { renderIcon } from './components/icons'
import ThemeSwitcher from './components/ThemeSwitcher.vue'
import { useLabels } from './composables/useLabels'
import { useAuthStore } from './stores/auth'
import { usePreferencesStore } from './stores/preferences'
import { buildThemeOverrides } from './theme/naive'

const { t, locale } = useI18n()
const route = useRoute()
const auth = useAuthStore()
const prefs = usePreferencesStore()
const labels = useLabels()

const theme = computed(() => (prefs.resolvedTheme === 'dark' ? darkTheme : null))
const themeOverrides = computed(() => buildThemeOverrides(prefs.resolvedTheme))
const uiLocale = computed(() => (locale.value === 'en' ? enUS : zhTW))
const uiDateLocale = computed(() => (locale.value === 'en' ? dateEnUS : dateZhTW))

/** The login page draws its own full-page brand; no top bar there. */
const bare = computed(() => route.name === 'login')

// --- navigation ------------------------------------------------------------------------

interface NavItem {
  name: string
  label: string
  icon: Component
  permission?: Permission
  /** Other route names highlighted with this item. */
  children?: string[]
}

const showNav = computed(() => auth.me !== null && auth.restriction === null)
// On narrow screens the menu starts collapsed (icons only) and collapses again after navigating.
const narrow = window.matchMedia('(max-width: 768px)')
const collapsed = ref(narrow.matches)
watch(
  () => route.name,
  () => {
    if (narrow.matches) collapsed.value = true
  },
)

const navItems = computed<NavItem[]>(() => [
  { name: 'home', label: t('nav.home'), icon: Home },
  {
    name: 'tenants',
    label: t('nav.tenants'),
    icon: BuildingSkyscraper,
    permission: 'tenant.read',
    children: ['tenant-detail'],
  },
  {
    name: 'users',
    label: t('nav.users'),
    icon: Users,
    permission: 'user.read',
    children: ['user-detail'],
  },
  {
    name: 'password-policies',
    label: t('nav.passwordPolicies'),
    icon: ShieldLock,
    permission: 'password_policy.manage',
  },
  { name: 'audit', label: t('nav.audit'), icon: ListDetails, permission: 'audit.read' },
  { name: 'settings', label: t('nav.settings'), icon: Settings, permission: 'settings.manage' },
  { name: 'account', label: t('nav.account'), icon: UserCircle },
])

const menuOptions = computed<MenuOption[]>(() =>
  navItems.value
    .filter((item) => !item.permission || auth.canAny(item.permission))
    .map((item) => ({
      key: item.name,
      label: () => h(RouterLink, { to: { name: item.name } }, () => item.label),
      icon: renderIcon(item.icon),
    })),
)

/** Shown on every page while the password is inside its policy's reminder window. */
const expiryReminder = computed(() => {
  const me = auth.me
  if (!me?.password_expiry_reminder || !me.password_expires_at || auth.restriction) return null
  const days = Math.max(
    0,
    Math.ceil((new Date(me.password_expires_at).getTime() - Date.now()) / 86_400_000),
  )
  return t('account.expiryReminder', { n: days, date: labels.dateTime(me.password_expires_at) })
})

const activeKey = computed(() => {
  const name = String(route.name ?? '')
  return navItems.value.find((i) => i.name === name || i.children?.includes(name))?.name ?? null
})
</script>

<template>
  <n-config-provider
    :locale="uiLocale"
    :date-locale="uiDateLocale"
    :theme="theme"
    :theme-overrides="themeOverrides"
  >
    <n-message-provider>
      <n-dialog-provider>
        <n-layout class="app-shell">
          <n-layout-header
            v-if="!bare"
            bordered
            class="app-header"
          >
            <router-link
              to="/"
              class="app-brand"
            >
              <brand-mark />
            </router-link>
            <span class="app-tagline">{{ t('app.tagline') }}</span>
            <div class="app-actions">
              <theme-switcher />
              <app-user-menu v-if="auth.me" />
            </div>
          </n-layout-header>
          <n-layout
            has-sider
            class="app-body"
            :class="{ 'app-body--bare': bare }"
          >
            <n-layout-sider
              v-if="showNav && !bare"
              bordered
              class="app-sider"
              collapse-mode="width"
              :collapsed-width="64"
              :width="220"
              :collapsed="collapsed"
              show-trigger="arrow-circle"
              :native-scrollbar="false"
              @collapse="collapsed = true"
              @expand="collapsed = false"
            >
              <n-menu
                :aria-label="t('nav.menu')"
                :value="activeKey"
                :options="menuOptions"
                :collapsed="collapsed"
                :collapsed-width="64"
                :collapsed-icon-size="20"
                :icon-size="18"
              />
            </n-layout-sider>
            <n-layout-content
              class="app-main"
              :content-class="bare ? undefined : 'app-content'"
            >
              <n-alert
                v-if="expiryReminder"
                type="warning"
                class="app-banner"
              >
                {{ expiryReminder }}
                <router-link
                  v-if="route.name !== 'account'"
                  :to="{ name: 'account' }"
                >
                  {{ t('account.changePasswordNow') }}
                </router-link>
              </n-alert>
              <router-view :key="route.fullPath.split('?')[0]" />
            </n-layout-content>
          </n-layout>
        </n-layout>
      </n-dialog-provider>
    </n-message-provider>
  </n-config-provider>
</template>

<style>
.app-shell {
  height: 100%;
  background:
    radial-gradient(
      900px circle at 0 0,
      color-mix(in srgb, var(--brand-violet) 14%, transparent),
      transparent 70%
    ),
    var(--bg-000);
}

/* Glass top bar and side bar (the only glass besides KPI tiles). */
.app-header,
.app-sider {
  background: var(--glass-fill);
  backdrop-filter: blur(10px);
  -webkit-backdrop-filter: blur(10px);
}

.app-header {
  display: flex;
  align-items: center;
  gap: var(--space-4);
  height: 56px;
  box-sizing: border-box;
  padding: 0 var(--space-5);
}

.app-brand {
  display: inline-flex;
  text-decoration: none;
  border-radius: var(--radius-sm);
}

.app-tagline {
  color: var(--ink-muted);
  font-size: var(--type-caption-size);
  line-height: var(--type-caption-line);
}

.app-actions {
  display: flex;
  align-items: center;
  gap: var(--space-2);
  margin-left: auto;
}

.app-body {
  height: calc(100% - 56px);
}

.app-body--bare {
  height: 100%;
}

.app-main {
  background: transparent;
}

.app-content {
  padding: var(--space-5);
}

.app-banner {
  margin-bottom: var(--space-4);
}

/* Selected menu item: bg-200 with a 2px accent indicator on the left. */
.app-sider .n-menu-item-content--selected::before {
  box-shadow: inset 2px 0 0 var(--accent);
}

.app-sider .n-menu-item-content a {
  color: inherit;
  text-decoration: none;
}

@media (max-width: 640px) {
  .app-header {
    padding: 0 var(--space-4);
  }

  .app-tagline {
    display: none;
  }

  .app-content {
    padding: var(--space-4);
  }
}
</style>
