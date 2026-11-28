<script setup lang="ts">
/**
 * Breadcrumb above the page title of nested pages, e.g. 客戶與 Site › Acme. Levels come from
 * the routes' `meta.parent` / `meta.title` (router/breadcrumbs.ts), dynamic names from the
 * pages (useBreadcrumbLabel). Every level but the last links back to where it was left,
 * query (filters, page) included; the app shell restores the scroll position.
 *
 * Drawn as arrow blocks (like a Powerline path bar): each level is a block whose right side
 * is cut into an arrow, the next block notched to receive it. Upper levels are neutral
 * (bg-300 / ink-muted, accent on hover and focus), the current level accent; no status
 * colors. Long names truncate with a tooltip; on narrow screens only the last two levels
 * ("parent › current") are shown. Renders nothing on top-level pages; pages in a menu group
 * start with the group's name (plain text, not a link), so they always have one.
 */
import { NEllipsis } from 'naive-ui'
import { computed } from 'vue'
import { useI18n } from 'vue-i18n'
import { RouterLink, useRoute, useRouter, type RouteLocationRaw } from 'vue-router'

import { trailOf } from '@/router/breadcrumbs'
import { groupOf } from '@/router/menu'
import { useBreadcrumbStore } from '@/stores/breadcrumbs'

interface Crumb {
  name: string
  label: string
  /** null: the current page, or a level that cannot be linked. */
  to: RouteLocationRaw | null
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
  const pages = records.map((record, index) => {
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
  const group = records[0] ? groupOf(String(records[0].name)) : undefined
  return group ? [{ name: group.key, label: t(group.title), to: null }, ...pages] : pages
})
</script>

<template>
  <nav
    v-if="crumbs.length > 1"
    class="crumbs crx-crumbs"
    :aria-label="t('nav.breadcrumb')"
  >
    <ol class="crumbs__list">
      <!-- Earlier blocks sit above later ones, so each arrow tip belongs to its own block. -->
      <li
        v-for="(crumb, index) in crumbs"
        :key="crumb.name"
        class="crumbs__item"
        :style="{ zIndex: crumbs.length - index }"
      >
        <router-link
          v-if="crumb.to !== null"
          :to="crumb.to"
          class="crumbs__block crumbs__block--link"
        >
          <n-ellipsis class="crumbs__text">
            {{ crumb.label }}
          </n-ellipsis>
        </router-link>
        <span
          v-else
          class="crumbs__block"
          :class="{ 'crumbs__block--current': index === crumbs.length - 1 }"
          :aria-current="index === crumbs.length - 1 ? 'page' : undefined"
        >
          <n-ellipsis class="crumbs__text">
            {{ crumb.label }}
          </n-ellipsis>
        </span>
      </li>
    </ol>
  </nav>
</template>

<style scoped>
.crumbs {
  /* Width of each block's arrow (and of the next block's notch receiving it). */
  --crumbs-arrow: 8px;
  /* Background showing between two blocks, along the arrow. */
  --crumbs-gap: 2px;

  margin-bottom: var(--space-3);
  font-size: var(--type-caption-size);
  line-height: var(--type-caption-line);
}

.crumbs__list {
  display: flex;
  flex-wrap: nowrap;
  align-items: center;
  min-width: 0;
  margin: 0;
  padding: 0;
  list-style: none;
}

.crumbs__item {
  /* Every block but the first is notched on the left and tucked under the previous arrow. */
  --crumbs-notch: var(--crumbs-arrow);

  position: relative;
  display: inline-flex;
  min-width: 0;
  margin-left: calc(var(--crumbs-gap) - var(--crumbs-arrow));
}

.crumbs__item:first-child {
  --crumbs-notch: 0px;

  margin-left: 0;
}

/*
 * The block itself is not clipped (so the focus ring stays visible); its background is a
 * ::before clipped into the arrow shape.
 */
.crumbs__block {
  position: relative;
  isolation: isolate;
  display: inline-flex;
  align-items: center;
  box-sizing: border-box;
  min-width: 0;
  height: 24px;
  padding: 0 calc(var(--space-2) + var(--crumbs-arrow)) 0
    calc(var(--space-3) + var(--crumbs-notch));
  border-radius: var(--radius-sm);
  color: var(--ink-muted);
  text-decoration: none;
}

.crumbs__block::before {
  position: absolute;
  inset: 0;
  z-index: -1;
  content: '';
  background: var(--bg-300);
  border-radius: 0;
  clip-path: polygon(
    0 0,
    calc(100% - var(--crumbs-arrow)) 0,
    100% 50%,
    calc(100% - var(--crumbs-arrow)) 100%,
    0 100%,
    var(--crumbs-notch) 50%
  );
}

/* The first visible block: square left edge with rounded corners. */
.crumbs__item:first-child .crumbs__block::before {
  border-radius: var(--radius-sm) 0 0 var(--radius-sm);
}

.crumbs__block--link:hover,
.crumbs__block--link:focus-visible {
  color: var(--accent);
}

.crumbs__block--link:focus-visible {
  outline: 2px solid var(--focus-ring);
  outline-offset: 2px;
}

.crumbs__block--current {
  color: var(--crumbs-current-ink);
}

.crumbs__block--current::before {
  background: var(--accent);
}

.crumbs__text {
  max-width: 240px;
}

/* Narrow screens: only the last two levels ("parent › current"). */
@media (max-width: 640px) {
  .crumbs__item:not(:nth-last-child(-n + 2)) {
    display: none;
  }

  .crumbs__item:nth-last-child(2) {
    --crumbs-notch: 0px;

    margin-left: 0;
  }

  .crumbs__item:nth-last-child(2) .crumbs__block::before {
    border-radius: var(--radius-sm) 0 0 var(--radius-sm);
  }

  .crumbs__text {
    max-width: 40vw;
  }
}
</style>

<style>
/*
 * Text on the accent block: bg-000 on the dark theme (accent is a light cyan there), on-primary
 * (white) on the light theme (accent is violet). Both reach 4.5:1 (AppBreadcrumb.spec.ts).
 */
[data-theme='dark'] .crx-crumbs {
  --crumbs-current-ink: var(--bg-000);
}

[data-theme='light'] .crx-crumbs {
  --crumbs-current-ink: var(--on-primary);
}
</style>
