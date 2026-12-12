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
import IdleLogoutWatcher from './components/IdleLogoutWatcher.vue'
import { renderIcon } from './components/icons'
import { NARROW_SCREEN_QUERY } from './components/layout'
import SiderToggle from './components/SiderToggle.vue'
import ThemeSwitcher from './components/ThemeSwitcher.vue'
import { useLabels } from './composables/useLabels'
import { trailOf } from './router/breadcrumbs'
import type { Permission } from './auth/permissions'
import { MENU, MENU_NAMES, groupOf, isGroup } from './router/menu'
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
// Wide screens: the account's choice (preferences.sidebar_collapsed, saved by SiderToggle).
// Narrow screens: the menu starts collapsed (icons only) and collapses again after navigating.
const narrow = window.matchMedia(NARROW_SCREEN_QUERY)
const collapsed = ref(narrow.matches || prefs.sidebarCollapsed)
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
  },
)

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
             on short pages; the page itself scrolls, under a sticky top bar and side menu. -->
        <div
          class="app-shell"
          :class="{ 'app-shell--bare': bare }"
        >
          <header
            v-if="!bare"
            class="app-header"
          >
            <sider-toggle
              v-if="showNav"
              v-model:collapsed="collapsed"
              controls="app-sider"
            />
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
          </header>
          <div class="app-body">
            <aside
              v-if="showNav && !bare"
              id="app-sider"
              class="app-sider"
              :class="{ 'app-sider--collapsed': collapsed }"
            >
              <n-menu
                :aria-label="t('nav.menu')"
                :value="activeKey"
                :options="menuOptions"
                :expanded-keys="expandedKeys"
                :dropdown-props="siderPopupProps"
                :collapsed="collapsed"
                :collapsed-width="64"
                :collapsed-icon-size="20"
                :icon-size="18"
                @update:expanded-keys="(keys: string[]) => (expandedKeys = keys)"
              />
            </aside>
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
              <!-- Keyed by path only: query (list filters) and hash (SSO ticket) changes keep
                   the page mounted. -->
              <router-view :key="route.path" />
            </main>
          </div>
        </div>
      </n-dialog-provider>
    </n-message-provider>
  </n-config-provider>
</template>

<style>
/*
 * Page frame (layout.spec.ts checks these rules): the shell is at least the window's height,
 * so its background reaches the bottom of short pages (login, TOTP, errors included). The
 * window scrolls; the top bar sticks to the top and the side menu below it, at full height,
 * so neither moves with the content.
 */
.app-shell {
  --crx-header-height: 56px;
  display: flex;
  flex-direction: column;
  min-height: 100vh;
  min-height: 100dvh;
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
  position: sticky;
  top: 0;
  z-index: 10;
  display: flex;
  flex: none;
  align-items: center;
  gap: var(--space-4);
  height: var(--crx-header-height);
  box-sizing: border-box;
  padding: 0 var(--space-5);
  border-bottom: 1px solid var(--glass-border);
}

.app-body {
  display: flex;
  flex: 1;
  align-items: flex-start;
}

.app-sider {
  position: sticky;
  top: var(--crx-header-height);
  flex: none;
  box-sizing: border-box;
  width: 220px;
  height: calc(100vh - var(--crx-header-height));
  height: calc(100dvh - var(--crx-header-height));
  overflow: hidden auto;
  border-right: 1px solid var(--glass-border);
  transition: width 0.2s ease;
}

.app-sider--collapsed {
  width: 64px;
}

.app-main {
  flex: 1;
  min-width: 0;
}

/* Without the top bar (login), the page fills the window by itself (.login-page). */
.app-shell--bare .app-main {
  align-self: stretch;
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

.app-content {
  padding: var(--space-5);
}

.app-banner {
  margin-bottom: var(--space-4);
}

/*
 * Selected menu item: nav-selected-bg (naive.ts, like the accent text and icon of the current
 * path) with a 2px accent bracket on each side, "[ ]". Both lines are
 * inset shadows of the same rounded ::before box, so the right one mirrors the left exactly
 * (thickness, corner radius, height). The box is inset by the same 8px on both sides,
 * expanded or collapsed (the collapsed menu only changes the content padding), and set here
 * so the two sides stay symmetric whatever Naive UI does.
 */
.app-sider .n-menu .n-menu-item-content--selected::before,
.app-sider .n-menu.n-menu--collapsed .n-menu-item-content--selected::before,
.app-sider .n-menu.n-menu--collapsed .n-menu-item-content--child-active::before {
  left: 8px;
  right: 8px;
  box-shadow:
    inset 2px 0 0 var(--accent),
    inset -2px 0 0 var(--accent);
}

/*
 * Collapsed to icons, a group's sub-items only show in its hover popup, so the group itself
 * carries the selection ("[ ]" on nav-selected-bg) while one of its pages is open. The doubled
 * class outranks Naive UI's hover fill, also while the popup is open.
 */
.app-sider
  .n-menu.n-menu--collapsed
  .n-menu-item-content.n-menu-item-content--child-active::before {
  background-color: var(--nav-selected-bg);
}

/* Naive UI gives every collapsed icon one color; the current one is accent. */
.app-sider .n-menu.n-menu--collapsed .n-menu-item-content--selected .n-menu-item-content__icon,
.app-sider .n-menu.n-menu--collapsed .n-menu-item-content--child-active .n-menu-item-content__icon {
  color: var(--accent);
}

/* That popup marks the open page the same way (fill and text color from naive.ts). */
.app-sider-popup.n-dropdown-menu
  .n-dropdown-option
  .n-dropdown-option-body.n-dropdown-option-body--active::before {
  left: 8px;
  right: 8px;
  box-shadow:
    inset 2px 0 0 var(--accent),
    inset -2px 0 0 var(--accent);
}

/*
 * Tree lines before the sub-items: "├", and "└" for the last one. The trunk runs down from
 * under the group's icon, along the icon's center: the root indent (32px) plus half the icon
 * box (20px). Each item's trunk also spans the 6px margin above it, so the pieces join. The
 * lines sit above the selected fill and never take clicks. Only in the expanded menu: the
 * collapsed menu's popup is outside .app-sider.
 */
.app-sider {
  --nav-branch-x: 42px;
  --nav-item-gap: 6px;
}

.app-sider .n-submenu-children .n-menu-item::before,
.app-sider .n-submenu-children .n-menu-item::after,
.app-sider .n-submenu > .n-menu-item > .n-menu-item-content:not(.n-menu-item-content--collapsed)::after {
  content: '';
  position: absolute;
  left: var(--nav-branch-x);
  z-index: 1;
  background: var(--ink-faint);
  pointer-events: none;
}

/* Trunk, from the group's icon to the bottom of its row (only while it is open). */
.app-sider .n-submenu > .n-menu-item > .n-menu-item-content:not(.n-menu-item-content--collapsed)::after {
  top: calc(50% + 12px);
  bottom: 0;
  width: 1px;
}

/* Trunk beside a sub-item: its whole height... */
.app-sider .n-submenu-children .n-menu-item::before {
  top: calc(-1 * var(--nav-item-gap));
  bottom: 0;
  width: 1px;
}

/* ...or, at the last one, down to the branch. */
.app-sider .n-submenu-children .n-menu-item:last-child::before {
  bottom: calc(50% - 1px);
}

/* Branch towards the sub-item's label. */
.app-sider .n-submenu-children .n-menu-item::after {
  top: 50%;
  width: 14px;
  height: 1px;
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
