<script setup lang="ts">
import {
  NButton,
  NConfigProvider,
  NDialogProvider,
  NLayout,
  NLayoutContent,
  NLayoutHeader,
  NLayoutSider,
  NMenu,
  NMessageProvider,
  NSpace,
  NText,
  darkTheme,
  dateEnUS,
  dateZhTW,
  enUS,
  zhTW,
  type MenuOption,
} from 'naive-ui'
import { useI18n } from 'vue-i18n'
import { computed, h, ref, watch } from 'vue'
import { RouterLink, useRoute, useRouter } from 'vue-router'

import type { Permission } from './auth/permissions'
import { usePreferredDark } from './composables/usePreferredDark'
import { useAuthStore } from './stores/auth'

const { t, locale } = useI18n()
const route = useRoute()
const router = useRouter()
const auth = useAuthStore()
const prefersDark = usePreferredDark()
const theme = computed(() => (prefersDark.value ? darkTheme : null))
const uiLocale = computed(() => (locale.value === 'en' ? enUS : zhTW))
const uiDateLocale = computed(() => (locale.value === 'en' ? dateEnUS : dateZhTW))

// --- navigation ------------------------------------------------------------------------

interface NavItem {
  name: string
  label: string
  permission?: Permission
  /** Other route names highlighted with this item. */
  children?: string[]
}

const showNav = computed(() => auth.me !== null && auth.restriction === null)
// On narrow screens the menu starts collapsed and closes again after choosing a page.
const narrow = window.matchMedia('(max-width: 768px)')
const collapsed = ref(narrow.matches)
watch(
  () => route.name,
  () => {
    if (narrow.matches) collapsed.value = true
  },
)

const navItems = computed<NavItem[]>(() => [
  { name: 'home', label: t('nav.home') },
  { name: 'tenants', label: t('nav.tenants'), permission: 'tenant.read', children: ['tenant-detail'] },
  { name: 'users', label: t('nav.users'), permission: 'user.read', children: ['user-detail'] },
  { name: 'audit', label: t('nav.audit'), permission: 'audit.read' },
  { name: 'settings', label: t('nav.settings'), permission: 'settings.manage' },
  { name: 'account', label: t('nav.account') },
])

const menuOptions = computed<MenuOption[]>(() =>
  navItems.value
    .filter((item) => !item.permission || auth.canAny(item.permission))
    .map((item) => ({
      key: item.name,
      label: () => h(RouterLink, { to: { name: item.name } }, () => item.label),
    })),
)

const activeKey = computed(() => {
  const name = String(route.name ?? '')
  return navItems.value.find((i) => i.name === name || i.children?.includes(name))?.name ?? null
})

async function logout(): Promise<void> {
  await auth.logout()
  await router.replace({ name: 'login' })
}
</script>

<template>
  <n-config-provider
    :locale="uiLocale"
    :date-locale="uiDateLocale"
    :theme="theme"
  >
    <n-message-provider>
      <n-dialog-provider>
        <n-layout class="app-shell">
          <n-layout-header
            bordered
            class="app-header"
          >
            <router-link
              to="/"
              class="brand"
            >
              <n-text strong>
                {{ t('app.name') }}
              </n-text>
            </router-link>
            <n-text
              depth="3"
              class="tagline"
            >
              {{ t('app.tagline') }}
            </n-text>
            <n-space
              v-if="auth.me"
              class="user-menu"
              align="center"
            >
              <n-button
                text
                @click="router.push({ name: 'account' })"
              >
                {{ auth.me.display_name || auth.me.username }}
              </n-button>
              <n-button
                size="small"
                @click="logout"
              >
                {{ t('nav.logout') }}
              </n-button>
            </n-space>
          </n-layout-header>
          <n-layout
            has-sider
            class="app-body"
          >
            <n-layout-sider
              v-if="showNav"
              bordered
              collapse-mode="width"
              :collapsed-width="0"
              :width="200"
              :collapsed="collapsed"
              show-trigger="arrow-circle"
              :native-scrollbar="false"
              @collapse="collapsed = true"
              @expand="collapsed = false"
            >
              <n-menu
                :value="activeKey"
                :options="menuOptions"
              />
            </n-layout-sider>
            <n-layout-content content-class="app-content">
              <router-view :key="route.fullPath.split('?')[0]" />
            </n-layout-content>
          </n-layout>
        </n-layout>
      </n-dialog-provider>
    </n-message-provider>
  </n-config-provider>
</template>

<style>
html,
body,
#app {
  height: 100%;
  margin: 0;
}

.app-shell {
  height: 100%;
}

.app-header {
  display: flex;
  align-items: baseline;
  gap: 12px;
  padding: 12px 24px;
}

.app-body {
  height: calc(100% - 49px);
}

.brand {
  text-decoration: none;
}

.user-menu {
  margin-left: auto;
}

.app-content {
  padding: 24px;
}

.form-modal {
  width: min(560px, calc(100vw - 32px));
}

@media (max-width: 640px) {
  .app-header {
    padding: 12px 16px;
  }

  .tagline {
    display: none;
  }

  .app-content {
    padding: 16px;
  }
}
</style>
