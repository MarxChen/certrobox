<script setup lang="ts">
import {
  NAlert,
  NConfigProvider,
  NDialogProvider,
  NMenu,
  NMessageProvider,
  darkTheme,
  dateEnUS,
  dateZhTW,
  enUS,
  zhTW,
  type DropdownProps,
  type MenuOption,
} from 'naive-ui'
import { useI18n } from 'vue-i18n'
import { computed, h, nextTick, onBeforeUnmount, onMounted, ref, watch } from 'vue'
import { RouterLink, useRoute, useRouter } from 'vue-router'

import AppBreadcrumb from './components/AppBreadcrumb.vue'
import AppUserMenu from './components/AppUserMenu.vue'
import BrandMark from './components/BrandMark.vue'
import GlobalSearch from './components/GlobalSearch.vue'
import IdleLogoutWatcher from './components/IdleLogoutWatcher.vue'
import NotificationBell from './components/NotificationBell.vue'
import SiderFooter from './components/SiderFooter.vue'
import { renderIcon } from './components/icons'
import { NARROW_SCREEN_QUERY } from './components/layout'
import SiderToggle from './components/SiderToggle.vue'
import ThemeSwitcher from './components/ThemeSwitcher.vue'
import { useLabels } from './composables/useLabels'
import { viewReloadKey } from './composables/viewReload'
import { trailOf } from './router/breadcrumbs'
import type { Permission } from './auth/permissions'
import { MENU, MENU_NAMES, groupOf, isGroup } from './router/menu'
import { useAuthStore } from './stores/auth'
import { useBreadcrumbStore } from './stores/breadcrumbs'
import { siderCollapsed, useCanvasFocusStore } from './stores/canvasFocus'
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
// UI v2 WP-5: the search has something to find with cert.read (certificates, targets) or, for
// platform accounts, tenant.read; the bell's lists all need cert.read.
const showSearch = computed(
  () =>
    showNav.value &&
    (auth.canAny('cert.read') || (auth.me?.tenant_id === null && auth.canAny('tenant.read'))),
)
const showBell = computed(() => showNav.value && auth.canAny('cert.read'))
// Wide screens: the account's choice (preferences.sidebar_collapsed, saved by SiderToggle).
// Narrow screens: the menu starts collapsed (icons only) and collapses again after navigating.
const narrow = window.matchMedia(NARROW_SCREEN_QUERY)
const collapsed = ref(narrow.matches || prefs.sidebarCollapsed)
// The topology "enlarged view" narrows the menu for as long as it lasts, without changing the
// menu's own state or the saved preference (stores/canvasFocus.ts); leaving the page ends it.
const focus = useCanvasFocusStore()
watch(
  () => prefs.sidebarCollapsed,
  (value) => {
    if (!narrow.matches) collapsed.value = value
  },
)
watch(
  () => route.name,
  () => {
    if (narrow.matches) collapsed.value = true
    focus.exit()
  },
)
const siderNarrow = computed(() => siderCollapsed(collapsed.value, focus.active))

function onSiderToggle(value: boolean): void {
  focus.exit()
  collapsed.value = value
}

function routeTitle(name: string): string {
  const title = router.getRoutes().find((r) => r.name === name)?.meta.title
  return title ? t(title) : name
}

function allowed(entry: { permission?: Permission }): boolean {
  return !entry.permission || auth.canAny(entry.permission)
}

function pageOption(name: string): MenuOption {
  return {
    key: name,
    label: () => h(RouterLink, { to: { name } }, () => routeTitle(name)),
  }
}

/** Groups expand into their sub-items; a group with no visible sub-item is left out. */
const menuOptions = computed<MenuOption[]>(() =>
  MENU.flatMap((entry): MenuOption[] => {
    if (!isGroup(entry)) {
      return allowed(entry) ? [{ ...pageOption(entry.name), icon: renderIcon(entry.icon) }] : []
    }
    const children = entry.children.filter(allowed).map((child) => pageOption(child.name))
    if (!children.length) return []
    return [{ key: entry.key, label: t(entry.title), icon: renderIcon(entry.icon), children }]
  }),
)

/** The pages from the top level down to this one (meta.parent). */
const trail = computed(() => trailOf(router.getRoutes(), String(route.name ?? '')))

// --- breadcrumb state and scroll position ----------------------------------------------

// The page (window) scrolls; the top bar and the side menu are sticky.
/** Scroll offset of the page, as last reported by its scroll event. */
let scrollTop = 0
let cancelRestore: (() => void) | null = null

function onScroll(): void {
  scrollTop = window.scrollY
}

onMounted(() => window.addEventListener('scroll', onScroll, { passive: true }))
onBeforeUnmount(() => window.removeEventListener('scroll', onScroll))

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
    window.scrollTo({ top })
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
      else window.scrollTo({ top: 0 })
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

/** Collapsed to icons, a group's sub-items show in this hover popup (styled below). */
const siderPopupProps: DropdownProps & { class: string } = { class: 'app-sider-popup' }

// Open groups: the user opens and closes them freely; reaching a page inside a group opens it.
const expandedKeys = ref<string[]>([])
watch(
  activeKey,
  (key) => {
    const group = key ? groupOf(key) : undefined
    if (group && !expandedKeys.value.includes(group.key)) {
      expandedKeys.value = [...expandedKeys.value, group.key]
    }
  },
  { immediate: true },
)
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
        <idle-logout-watcher v-if="auth.me" />
        <!-- The shell is at least as tall as the window, so the background reaches the bottom
             on short pages; the page itself scrolls. DS v2 (AppShell.md): a floating dark side
             menu on the left, and beside it a floating top bar above the content, all 20px
             apart; the side menu and the top bar are sticky. -->
        <div
          class="app-shell"
          :class="{ 'app-shell--bare': bare }"
        >
          <aside
            v-if="showNav && !bare"
            id="app-sider"
            class="app-sider"
            :class="{ 'app-sider--collapsed': siderNarrow }"
          >
            <div
              v-if="!siderNarrow"
              class="crx-nav__section app-sider__section"
            >
              {{ t('nav.section') }}
            </div>
            <div class="app-sider__menu">
              <n-menu
                :aria-label="t('nav.menu')"
                :value="activeKey"
                :options="menuOptions"
                :expanded-keys="expandedKeys"
                :dropdown-props="siderPopupProps"
                :collapsed="siderNarrow"
                :collapsed-width="64"
                :collapsed-icon-size="20"
                :icon-size="20"
                :indent="16"
                @update:expanded-keys="(keys: string[]) => (expandedKeys = keys)"
              />
            </div>
            <sider-footer :collapsed="siderNarrow" />
          </aside>
          <div class="app-body">
            <header
              v-if="!bare"
              class="app-header"
            >
              <sider-toggle
                v-if="showNav"
                :collapsed="siderNarrow"
                controls="app-sider"
                @update:collapsed="onSiderToggle"
              />
              <router-link
                to="/"
                class="app-brand"
                :aria-label="t('app.name')"
              >
                <brand-mark />
              </router-link>
              <span class="app-tagline">{{ t('app.tagline') }}</span>
              <div class="app-actions">
                <global-search v-if="showSearch" />
                <theme-switcher />
                <notification-bell v-if="showBell" />
                <app-user-menu v-if="auth.me" />
              </div>
            </header>
            <main
              class="app-main"
              :class="{ 'app-content': !bare }"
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
              <!-- Keyed by path: query (list filters) and hash (SSO ticket) changes keep the
                   page mounted; viewReloadKey remounts it on purpose (composables/viewReload). -->
              <router-view :key="`${route.path}#${viewReloadKey}`" />
            </main>
          </div>
        </div>
      </n-dialog-provider>
    </n-message-provider>
  </n-config-provider>
</template>

<style>
/*
 * Page frame (DS v2 AppShell.md; layout.spec.ts checks these rules): the shell is at least the
 * window's height, so the page background reaches the bottom of short pages (login, TOTP,
 * errors included), with a 20px gutter (page-gutter) around and between its parts. The window
 * scrolls; the side menu (left, full height) and the top bar (above the content) are sticky,
 * so neither moves with the content.
 */
.app-shell {
  display: flex;
  align-items: flex-start;
  gap: var(--page-gutter);
  box-sizing: border-box;
  min-height: 100vh;
  min-height: 100dvh;
  padding: var(--page-gutter);
  background: var(--bg-000);
}

/* Without the top bar (login), the page fills the window by itself (.login-page). */
.app-shell--bare {
  padding: 0;
}

.app-body {
  display: flex;
  flex: 1;
  flex-direction: column;
  gap: var(--page-gutter);
  align-self: stretch;
  min-width: 0;
}

/*
 * The top bar is a floating card. While the page scrolls under it, the strip above it (the
 * gutter) is painted with the page color by a second shadow, so content never shows there.
 */
.app-header {
  position: sticky;
  top: var(--page-gutter);
  z-index: 10;
  display: flex;
  flex: none;
  align-items: center;
  gap: var(--space-4);
  height: var(--header-height);
  box-sizing: border-box;
  padding: 0 var(--space-4);
  border-radius: var(--radius-xl);
  background: var(--bg-100);
  box-shadow:
    var(--shadow-card),
    0 calc(-1 * var(--page-gutter)) 0 var(--page-gutter) var(--bg-000);
  /*
   * The top bar's own width decides what fits (container queries below and in GlobalSearch),
   * not the window: with the side menu open, a 1000px window leaves a ~700px top bar.
   */
  container: crx-header / inline-size;
}

/* The side menu: dark in both themes, rounded, the full window height minus the gutters. */
.app-sider {
  position: sticky;
  top: var(--page-gutter);
  z-index: 11;
  display: flex;
  flex: none;
  flex-direction: column;
  box-sizing: border-box;
  width: var(--sidebar-width);
  height: calc(100vh - 2 * var(--page-gutter));
  height: calc(100dvh - 2 * var(--page-gutter));
  padding: var(--space-3) 0 0;
  border-radius: var(--radius-xl);
  background: var(--sidebar-bg);
  color: var(--sidebar-ink);
  transition: width 0.2s ease;
}

[data-theme='dark'] .app-sider {
  box-shadow: 0 0 0 1px var(--hairline);
}

.app-sider--collapsed {
  width: var(--sidebar-collapsed-width);
}

.app-sider__section {
  margin-top: 0;
}

/* Only the menu scrolls; the footer stays at the bottom. */
.app-sider__menu {
  flex: 1;
  min-height: 0;
  overflow: hidden auto;
}

.app-main {
  flex: 1;
  min-width: 0;
}

.app-shell--bare .app-main {
  align-self: stretch;
}

.app-brand {
  display: inline-flex;
  text-decoration: none;
  border-radius: var(--radius-sm);
}

.app-tagline {
  flex: none;
  white-space: nowrap;
  color: var(--ink-muted);
  font-size: var(--type-caption-size);
  line-height: var(--type-caption-line);
}

/*
 * A narrow top bar drops the tagline instead of squeezing it into one character per line
 * (owner 2026-12-14); narrower still, the search becomes a capsule (GlobalSearch.vue) and the
 * logo loses its word mark, so the buttons always stay inside the bar.
 */
@container crx-header (max-width: 920px) {
  .app-tagline {
    display: none;
  }
}

@container crx-header (max-width: 600px) {
  .app-brand .brand__text {
    display: none;
  }
}

@container crx-header (max-width: 340px) {
  .app-header .app-actions {
    gap: var(--space-1);
  }
}

.app-actions {
  display: flex;
  align-items: center;
  gap: var(--space-2);
  margin-left: auto;
}

.app-banner {
  margin-bottom: var(--space-4);
}

/*
 * Selected menu item (DS v2, Q-20): a pill in nav-selected-bg with nav-selected-ink text and
 * icon (naive.ts), framed by a 1px nav-selected-border (visible on the dark theme only). The
 * pill is inset by the same 8px on both sides, expanded or collapsed.
 */
.app-sider .n-menu .n-menu-item-content--selected::before,
.app-sider .n-menu.n-menu--collapsed .n-menu-item-content--selected::before,
.app-sider .n-menu.n-menu--collapsed .n-menu-item-content--child-active::before {
  left: 8px;
  right: 8px;
  box-shadow: inset 0 0 0 1px var(--nav-selected-border);
}

/*
 * Collapsed to icons, a group's sub-items only show in its hover popup, so the group itself
 * carries the selection (the pill) while one of its pages is open. The doubled class outranks
 * Naive UI's hover fill, also while the popup is open.
 */
.app-sider
  .n-menu.n-menu--collapsed
  .n-menu-item-content.n-menu-item-content--child-active::before {
  background-color: var(--nav-selected-bg);
}

/* Naive UI gives every collapsed icon one color; the current one is drawn on the pill. */
.app-sider .n-menu.n-menu--collapsed .n-menu-item-content--selected .n-menu-item-content__icon,
.app-sider .n-menu.n-menu--collapsed .n-menu-item-content--child-active .n-menu-item-content__icon {
  color: var(--nav-selected-ink);
}

/*
 * Sub-items: 34px rows in the muted side bar color, until hovered or selected. Naive UI sizes
 * every item content inside a group to the full item height (40px); the content must follow
 * the 34px row, or the last sub-item's pill is cut by the group's overflow: hidden.
 */
.app-sider .n-submenu-children .n-menu-item {
  height: 34px;
}

.app-sider .n-submenu-children .n-menu-item-content {
  height: 100%;
}

.app-sider
  .n-submenu-children
  .n-menu-item-content:not(.n-menu-item-content--selected)
  .n-menu-item-content-header {
  color: var(--sidebar-muted);
}

.app-sider
  .n-submenu-children
  .n-menu-item-content:not(.n-menu-item-content--selected):hover
  .n-menu-item-content-header {
  color: var(--sidebar-ink);
}

.app-sider .n-menu-item-content a {
  color: inherit;
  text-decoration: none;
}

@media (max-width: 640px) {
  .app-shell {
    --page-gutter: var(--space-3);
  }

  .app-header {
    gap: var(--space-2);
    padding: 0 var(--space-3);
  }
}

/* Small phones: the logo mark alone, so the top bar never scrolls sideways. */
@media (max-width: 480px) {
  .app-brand .brand__text {
    display: none;
  }
}
</style>
