<script setup lang="ts">
/**
 * Breadcrumb above the page title of nested pages, e.g. 組織與 Site › Acme. Levels come from
 * the routes' `meta.parent` / `meta.title` (router/breadcrumbs.ts), dynamic names from the
 * pages (useBreadcrumbLabel). Every level but the last links back to where it was left,
 * query (filters, page) included; the app shell restores the scroll position.
 *
 * Drawn as DS v2 pills (docs/ui/components/Breadcrumb.md, global .crx-crumbs classes): each
 * level is a bg-100 pill with the card shadow, levels separated by a chevron in ink-faint.
 * Upper levels are ink-muted (accent on hover and focus); the current level is ink, 600, and
 * not a link; no status colors. Long names truncate with a tooltip; on narrow screens only the
 * last two levels ("parent › current") are shown. Top-level pages show one level (the page
 * itself); pages in a menu group start with the group's name (plain text, not a link). The
 * first level carries its menu icon.
 */
import { ChevronRight } from '@vicons/tabler'
import { NEllipsis, NIcon } from 'naive-ui'
import { computed, type Component } from 'vue'
import { useI18n } from 'vue-i18n'
import { RouterLink, useRoute, useRouter, type RouteLocationRaw } from 'vue-router'

import { trailOf } from '@/router/breadcrumbs'
import { MENU, groupOf, isGroup, type MenuItem } from '@/router/menu'
import { useBreadcrumbStore } from '@/stores/breadcrumbs'

interface Crumb {
  name: string
  label: string
  /** null: the current page, or a level that cannot be linked. */
  to: RouteLocationRaw | null
  /** Only the first level: the menu icon of the section the page is in. */
  icon?: Component
}

const { t } = useI18n()
const route = useRoute()
const router = useRouter()
const store = useBreadcrumbStore()

/** Where a level links to: its last visited URL when that is still the same item. */
function locationOf(name: string): RouteLocationRaw | null {
  const remembered = store.lastLocation[name]
  if (remembered !== undefined) {
    const target = router.resolve(remembered)
    // Params shared with the current page must agree (e.g. the same customer).
    const consistent = Object.entries(target.params).every(
      ([key, value]) => route.params[key] === undefined || route.params[key] === value,
    )
    if (target.name === name && consistent) return remembered
  }
  const record = router.getRoutes().find((r) => r.name === name)
  const keys = [...(record?.path.matchAll(/:(\w+)/g) ?? [])].map((m) => m[1] ?? '')
  try {
    const params = Object.fromEntries(keys.map((key) => [key, route.params[key] ?? '']))
    const location = { name, params }
    router.resolve(location)
    return location
  } catch {
    // The level needs a param this page does not have: show it as plain text.
    return null
  }
}

const crumbs = computed<Crumb[]>(() => {
  const records = trailOf(router.getRoutes(), String(route.name ?? ''))
  const pages: Crumb[] = records.map((record, index) => {
    const name = String(record.name)
    const title = record.meta.title
    return {
      name,
      label: store.labels[name] ?? (title ? t(title) : name),
      to: index === records.length - 1 ? null : locationOf(name),
    }
  })
  // A page in a menu group starts with the group's name, which is not a page (no link):
  // 使用者 › 本機帳號 › …, 使用者 › 密碼規則.
  const first = records[0] ? String(records[0].name) : ''
  const group = groupOf(first)
  const trail = group ? [{ name: group.key, label: t(group.title), to: null }, ...pages] : pages
  // The first level carries its menu icon: the group's, or the top-level item's.
  const icon = group?.icon ?? MENU.find((e): e is MenuItem => !isGroup(e) && e.name === first)?.icon
  const [head, ...rest] = trail
  return head ? [{ ...head, icon }, ...rest] : []
})
</script>

<template>
  <nav
    v-if="crumbs.length > 0"
    class="crumbs"
    :aria-label="t('nav.breadcrumb')"
  >
    <ol class="crumbs__list crx-crumbs">
      <li
        v-for="(crumb, index) in crumbs"
        :key="crumb.name"
        class="crumbs__item"
      >
        <n-icon
          v-if="index > 0"
          class="crumbs__sep crx-crumbs__sep"
          :size="16"
          aria-hidden="true"
        >
          <chevron-right />
        </n-icon>
        <router-link
          v-if="crumb.to !== null"
          :to="crumb.to"
          class="crumbs__block crumbs__block--link crx-crumbs__item"
        >
          <n-icon
            v-if="crumb.icon"
            class="crumbs__icon"
            :size="16"
            :component="crumb.icon"
            aria-hidden="true"
          />
          <n-ellipsis class="crumbs__text">
            {{ crumb.label }}
          </n-ellipsis>
        </router-link>
        <span
          v-else
          class="crumbs__block crx-crumbs__item"
          :class="{
            'crumbs__block--current crx-crumbs__item--current': index === crumbs.length - 1,
          }"
          :aria-current="index === crumbs.length - 1 ? 'page' : undefined"
        >
          <n-icon
            v-if="crumb.icon"
            class="crumbs__icon"
            :size="16"
            :component="crumb.icon"
            aria-hidden="true"
          />
          <n-ellipsis class="crumbs__text">
            {{ crumb.label }}
          </n-ellipsis>
        </span>
      </li>
    </ol>
  </nav>
</template>

<style scoped>
/* Pill colors, size and hover come from the global .crx-crumbs classes (components.css). */
.crumbs__list {
  flex-wrap: nowrap;
  min-width: 0;
  padding: 0;
  list-style: none;
}

.crumbs__item {
  display: inline-flex;
  align-items: center;
  gap: var(--space-2);
  min-width: 0;
}

.crumbs__block {
  min-width: 0;
}

.crumbs__text {
  max-width: 240px;
}

/* Narrow screens: only the last two levels ("parent › current"). */
@media (max-width: 640px) {
  .crumbs__item:not(:nth-last-child(-n + 2)) {
    display: none;
  }

  /* Now the first visible level: no chevron in front of it. */
  .crumbs__item:nth-last-child(2) .crumbs__sep {
    display: none;
  }

  .crumbs__text {
    max-width: 40vw;
  }
}
</style>
