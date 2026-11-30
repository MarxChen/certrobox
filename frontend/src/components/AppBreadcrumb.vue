<script setup lang="ts">
/**
 * Breadcrumb above the page title of nested pages, e.g. 客戶與 Site › Acme. Levels come from
 * the routes' `meta.parent` / `meta.title` (router/breadcrumbs.ts), dynamic names from the
 * pages (useBreadcrumbLabel). Every level but the last links back to where it was left,
 * query (filters, page) included; the app shell restores the scroll position.
 *
 * Drawn as arrow blocks (like a Powerline path bar): each level is a block whose right side
 * is cut into an arrow, the next block notched to receive it. Upper levels are neutral
 * (bg-300 / ink-muted, accent on hover and focus) with a crumb-border outline; the current
 * level is primary on the dark theme, accent with the outline on the light one; no status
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
  --crumbs-height: 28px;
  /* Width of each block's arrow (and of the next block's notch receiving it). */
  --crumbs-arrow: 9px;
  /* Background showing between two blocks, along the arrow. */
  --crumbs-gap: 2px;

  /*
   * The outline is 1px measured across each edge, slanted ones included. With slope
   * s = arrow / (height / 2), a slanted edge moves sideways by s per px of height (--crumbs-rise)
   * and by sqrt(1 + s²) px per px across it, 1px of which the inner box's inset already covers
   * (--crumbs-lean is the rest). AppBreadcrumb.spec.ts checks the resulting distances.
   */
  --crumbs-rise: 0.643px;
  --crumbs-lean: 0.189px;

  margin-bottom: var(--space-3);
  font-size: var(--type-body-size);
  line-height: var(--type-body-line);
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
  /* The same notch in the inner shape: where it starts at the top and bottom, and its tip. */
  --crumbs-inner-edge: calc(var(--crumbs-rise) + var(--crumbs-lean));
  --crumbs-inner-notch: calc(var(--crumbs-arrow) + var(--crumbs-lean));
  --crumbs-radius: 0px;

  position: relative;
  display: inline-flex;
  min-width: 0;
  margin-left: calc(var(--crumbs-gap) - var(--crumbs-arrow));
}

/* The first block: straight left edge with rounded corners. */
.crumbs__item:first-child {
  --crumbs-notch: 0px;
  --crumbs-inner-edge: 0px;
  --crumbs-inner-notch: 0px;
  --crumbs-radius: var(--radius-sm);

  margin-left: 0;
}

/* A block showing its focus ring comes to the front, so no neighbor covers the ring. */
.crumbs__item:has(:focus-visible) {
  z-index: 100 !important;
}

/*
 * The block itself is not clipped (so the focus ring stays visible). Its shape is two stacked
 * arrows: ::before in the outline color, and ::after on top of it in the fill color, smaller by
 * 1px all around; a border would not follow a clipped edge.
 */
.crumbs__block {
  --crumbs-fill: var(--bg-300);
  --crumbs-outline: var(--crumb-border);

  position: relative;
  isolation: isolate;
  display: inline-flex;
  align-items: center;
  box-sizing: border-box;
  min-width: 0;
  height: var(--crumbs-height);
  padding: 0 calc(var(--space-2) + 1px + var(--crumbs-arrow)) 0
    calc(var(--space-3) + 2px + var(--crumbs-notch));
  border-radius: var(--radius-sm);
  color: var(--ink-muted);
  text-decoration: none;
}

.crumbs__block::before {
  position: absolute;
  inset: 0;
  z-index: -2;
  content: '';
  background: var(--crumbs-outline);
  border-radius: var(--crumbs-radius) 0 0 var(--crumbs-radius);
  clip-path: polygon(
    0 0,
    calc(100% - var(--crumbs-arrow)) 0,
    100% 50%,
    calc(100% - var(--crumbs-arrow)) 100%,
    0 100%,
    var(--crumbs-notch) 50%
  );
}

.crumbs__block::after {
  position: absolute;
  inset: 1px;
  z-index: -1;
  content: '';
  background: var(--crumbs-fill);
  border-radius: max(0px, var(--crumbs-radius) - 1px) 0 0 max(0px, var(--crumbs-radius) - 1px);
  clip-path: polygon(
    var(--crumbs-inner-edge) 0,
    calc(100% - var(--crumbs-arrow) + var(--crumbs-rise) - var(--crumbs-lean)) 0,
    calc(100% - var(--crumbs-lean)) 50%,
    calc(100% - var(--crumbs-arrow) + var(--crumbs-rise) - var(--crumbs-lean)) 100%,
    var(--crumbs-inner-edge) 100%,
    var(--crumbs-inner-notch) 50%
  );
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
  --crumbs-fill: var(--crumbs-current-fill);
  --crumbs-outline: var(--crumbs-current-outline);

  color: var(--on-primary);
}

.crumbs__text {
  max-width: 240px;
}

/* Narrow screens: only the last two levels ("parent › current"). */
@media (max-width: 640px) {
  .crumbs__item:not(:nth-last-child(-n + 2)) {
    display: none;
  }

  /* Now the first visible block. */
  .crumbs__item:nth-last-child(2) {
    --crumbs-notch: 0px;
    --crumbs-inner-edge: 0px;
    --crumbs-inner-notch: 0px;
    --crumbs-radius: var(--radius-sm);

    margin-left: 0;
  }

  .crumbs__text {
    max-width: 40vw;
  }
}
</style>

<style>
/*
 * The current level, always with on-primary (white) text: primary without an outline on the
 * dark theme (the outline takes the fill color), accent (violet) with one on the light theme.
 * AppBreadcrumb.spec.ts checks the contrasts.
 */
[data-theme='dark'] .crx-crumbs {
  --crumbs-current-fill: var(--primary);
  --crumbs-current-outline: var(--primary);
}

[data-theme='light'] .crx-crumbs {
  --crumbs-current-fill: var(--accent);
  --crumbs-current-outline: var(--crumb-border);
}
</style>
