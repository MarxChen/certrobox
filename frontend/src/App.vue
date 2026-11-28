<script setup lang="ts">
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
import { computed, h, nextTick, onBeforeUnmount, ref, watch } from 'vue'
import { RouterLink, useRoute, useRouter } from 'vue-router'

import AppBreadcrumb from './components/AppBreadcrumb.vue'
import AppUserMenu from './components/AppUserMenu.vue'
import BrandMark from './components/BrandMark.vue'
import { renderIcon } from './components/icons'
import ThemeSwitcher from './components/ThemeSwitcher.vue'
import { useLabels } from './composables/useLabels'
import { trailOf } from './router/breadcrumbs'
import { MENU, MENU_NAMES } from './router/menu'
import { useAuthStore } from './stores/auth'
import { useBreadcrumbStore } from './stores/breadcrumbs'
import { usePreferencesStore } from './stores/preferences'
import { buildThemeOverrides } from './theme/naive'

const { t, locale } = useI18n()
const route = useRoute()
const router = useRouter()
const auth = useAuthStore()
const prefs = usePreferencesStore()
const crumbs = useBreadcrumbStore()
const labels = useLabels()

const theme = computed(() => (prefs.resolvedTheme === 'dark' ? darkTheme : null))
const themeOverrides = computed(() => buildThemeOverrides(prefs.resolvedTheme))
const uiLocale = computed(() => (locale.value === 'en' ? enUS : zhTW))
const uiDateLocale = computed(() => (locale.value === 'en' ? dateEnUS : dateZhTW))

/** The login page draws its own full-page brand; no top bar there. */
const bare = computed(() => route.name === 'login' || route.name === 'login-sso')

// --- navigation ------------------------------------------------------------------------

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

function routeTitle(name: string): string {
  const title = router.getRoutes().find((r) => r.name === name)?.meta.title
  return title ? t(title) : name
}

const menuOptions = computed<MenuOption[]>(() =>
  MENU.filter((item) => !item.permission || auth.canAny(item.permission)).map((item) => ({
    key: item.name,
    label: () => h(RouterLink, { to: { name: item.name } }, () => routeTitle(item.name)),
    icon: renderIcon(item.icon),
  })),
)

/** The pages from the top level down to this one (meta.parent). */
const trail = computed(() => trailOf(router.getRoutes(), String(route.name ?? '')))

// --- breadcrumb state and scroll position ----------------------------------------------

const content = ref<InstanceType<typeof NLayoutContent> | null>(null)
/** Scroll offset of the content area, as last reported by its scroll event. */
let scrollTop = 0
let cancelRestore: (() => void) | null = null

function onContentScroll(event: Event): void {
  scrollTop = (event.target as HTMLElement).scrollTop
}

/**
 * Scroll to `top` once the page is tall enough: lists render after their data arrives, so
 * keep trying for a while. Any user scrolling input stops it.
 */
function restoreScroll(top: number): void {
  cancelRestore?.()
  const deadline = performance.now() + 1500
  let frame = 0
  const stop = () => {
    cancelAnimationFrame(frame)
    for (const type of ['wheel', 'touchstart', 'keydown', 'pointerdown'] as const) {
      window.removeEventListener(type, stop)
    }
    cancelRestore = null
  }
  const step = () => {
    content.value?.scrollTo({ top })
    if (Math.abs(scrollTop - top) <= 1 || performance.now() > deadline) stop()
    else frame = requestAnimationFrame(step)
  }
  for (const type of ['wheel', 'touchstart', 'keydown', 'pointerdown'] as const) {
    window.addEventListener(type, stop, { passive: true })
  }
  cancelRestore = stop
  frame = requestAnimationFrame(step)
}

onBeforeUnmount(() => cancelRestore?.())

// Before the next page renders: drop the labels of the page being left (a new page supplies
// its own after mounting), and remember how the page was left.
watch(
  () => route.fullPath,
  (to, from) => {
    if (from !== undefined) crumbs.saveScroll(from, scrollTop)
    if (route.name !== undefined) crumbs.remember(String(route.name), to)
  },
  { immediate: true },
)
watch(
  () => route.path,
  () => {
    crumbs.clearLabels()
    const saved = crumbs.scrollOf(route.fullPath)
    void nextTick(() => {
      if (saved !== undefined) restoreScroll(saved)
      else content.value?.scrollTo({ top: 0 })
    })
  },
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

/** The menu item this page sits under: the nearest level of its trail that is in the menu. */
const activeKey = computed(() => {
  const names = trail.value.map((r) => String(r.name))
  return names.reverse().find((name) => MENU_NAMES.has(name)) ?? null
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
              ref="content"
              class="app-main"
              :content-class="bare ? undefined : 'app-content'"
              :on-scroll="onContentScroll"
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
              <app-breadcrumb v-if="showNav && !bare" />
              <!-- Keyed by path only: query (list filters) and hash (SSO ticket) changes keep
                   the page mounted. -->
              <router-view :key="route.path" />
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

/*
 * Selected menu item: bg-200 with a 2px accent bracket on each side, "[ ]". Both lines are
 * inset shadows of the same rounded ::before box, so the right one mirrors the left exactly
 * (thickness, corner radius, height). The box is inset by the same 8px on both sides,
 * expanded or collapsed (the collapsed menu only changes the content padding), and set here
 * so the two sides stay symmetric whatever Naive UI does.
 */
.app-sider .n-menu .n-menu-item-content--selected::before,
.app-sider .n-menu.n-menu--collapsed .n-menu-item-content--selected::before {
  left: 8px;
  right: 8px;
  box-shadow:
    inset 2px 0 0 var(--accent),
    inset -2px 0 0 var(--accent);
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
