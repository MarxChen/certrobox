<script setup lang="ts">
/**
 * Breadcrumb above the page title of nested pages, e.g. 客戶與 Site › Acme. Levels come from
 * the routes' `meta.parent` / `meta.title` (router/breadcrumbs.ts), dynamic names from the
 * pages (useBreadcrumbLabel). Every level but the last links back to where it was left,
 * query (filters, page) included; the app shell restores the scroll position.
 *
 * Long names truncate with a tooltip; on narrow screens only "parent › current" is shown.
 * Renders nothing on top-level pages.
 */
import { NEllipsis } from 'naive-ui'
import { computed } from 'vue'
import { useI18n } from 'vue-i18n'
import { RouterLink, useRoute, useRouter, type RouteLocationRaw } from 'vue-router'

import { trailOf } from '@/router/breadcrumbs'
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
  return records.map((record, index) => {
    const name = String(record.name)
    const title = record.meta.title
    return {
      name,
      label: store.labels[name] ?? (title ? t(title) : name),
      to: index === records.length - 1 ? null : locationOf(name),
    }
  })
})
</script>

<template>
  <nav
    v-if="crumbs.length > 1"
    class="crumbs"
    :aria-label="t('nav.breadcrumb')"
  >
    <ol class="crumbs__list">
      <li
        v-for="(crumb, index) in crumbs"
        :key="crumb.name"
        class="crumbs__item"
      >
        <span
          v-if="index > 0"
          class="crumbs__sep"
          aria-hidden="true"
        >›</span>
        <router-link
          v-if="crumb.to !== null"
          :to="crumb.to"
          class="crumbs__link"
        >
          <n-ellipsis class="crumbs__text">
            {{ crumb.label }}
          </n-ellipsis>
        </router-link>
        <span
          v-else
          class="crumbs__current"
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
  display: inline-flex;
  align-items: center;
  min-width: 0;
}

.crumbs__sep {
  flex: none;
  padding: 0 var(--space-2);
  color: var(--ink-muted);
}

.crumbs__link,
.crumbs__current {
  display: inline-flex;
  min-width: 0;
}

.crumbs__link {
  color: var(--accent);
  text-decoration: none;
  border-radius: 2px;
}

.crumbs__link:hover {
  text-decoration: underline;
}

.crumbs__link:focus-visible {
  outline: 2px solid var(--accent);
  outline-offset: 2px;
}

.crumbs__current {
  color: var(--ink-muted);
}

.crumbs__text {
  max-width: 240px;
}

/* Narrow screens: only "parent › current". */
@media (max-width: 640px) {
  .crumbs__item:not(:nth-last-child(-n + 2)) {
    display: none;
  }

  .crumbs__item:nth-last-child(2) .crumbs__sep {
    display: none;
  }

  .crumbs__text {
    max-width: 40vw;
  }
}
</style>
