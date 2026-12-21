/**
 * List state mirrored in the URL query: filters, page, page size and (for lists that sort)
 * sort order. Read once when the page is created; written back with `router.replace` when the
 * list commits a change, so the URL (and the breadcrumb's "back to the list") always reopens
 * the list as it was left. The router view is keyed by path only, so replacing the query does
 * not remount the page.
 *
 * Values equal to their default are left out of the URL, and query keys the list does not own
 * (e.g. another component's) are kept.
 */

import { ref, type Ref } from 'vue'
import { useRoute, useRouter, type LocationQuery, type LocationQueryRaw } from 'vue-router'

export type ListFilters = Record<string, string | null>

export interface ListQueryOptions {
  pageSize?: number
}

export const DEFAULT_PAGE_SIZE = 20

/** Rows per page a list may offer (M5 WP-2d, F-4); the certificate list API allows up to 200. */
export const PAGE_SIZES: readonly number[] = [20, 50, 100, 200]

/** A page size from the URL, kept to the offered sizes (anything else: the default). */
export function offeredPageSize(value: number, fallback = DEFAULT_PAGE_SIZE): number {
  return PAGE_SIZES.includes(value) ? value : fallback
}

const PAGE = 'page'
const PAGE_SIZE = 'pageSize'
const SORT = 'sort'

function text(query: LocationQuery, key: string): string | null {
  const value = query[key]
  return typeof value === 'string' && value !== '' ? value : null
}

function positiveInt(query: LocationQuery, key: string, fallback: number): number {
  const value = Number(text(query, key))
  return Number.isInteger(value) && value > 0 ? value : fallback
}

/** The list state found in `query`, with `defaults` for anything missing or malformed. */
export function readListQuery<F extends ListFilters>(
  query: LocationQuery,
  defaults: F,
  pageSize = DEFAULT_PAGE_SIZE,
): { filters: F; page: number; pageSize: number; sort: string | null } {
  const filters = { ...defaults }
  for (const key of Object.keys(defaults) as (keyof F & string)[]) {
    const value = text(query, key)
    if (value !== null) filters[key] = value as F[typeof key]
  }
  return {
    filters,
    page: positiveInt(query, PAGE, 1),
    pageSize: positiveInt(query, PAGE_SIZE, pageSize),
    sort: text(query, SORT),
  }
}

/** `query` with the list state written in (defaults removed, other keys kept). */
export function writeListQuery<F extends ListFilters>(
  query: LocationQuery,
  defaults: F,
  state: { filters: F; page: number; pageSize: number; sort: string | null },
  pageSize = DEFAULT_PAGE_SIZE,
): LocationQueryRaw {
  const out: LocationQueryRaw = { ...query }
  const put = (key: string, value: string | null, fallback: string | null) => {
    if (value === null || value === '' || value === fallback) delete out[key]
    else out[key] = value
  }
  for (const key of Object.keys(defaults)) {
    put(key, state.filters[key] ?? null, defaults[key] ?? null)
  }
  put(PAGE, String(state.page), '1')
  put(PAGE_SIZE, String(state.pageSize), String(pageSize))
  put(SORT, state.sort, null)
  return out
}

export function useListQuery<F extends ListFilters>(
  defaults: F,
  options: ListQueryOptions = {},
): {
  filters: Ref<F>
  page: Ref<number>
  pageSize: Ref<number>
  /** Reserved for sortable lists: a column key, prefixed with "-" for descending. */
  sort: Ref<string | null>
  /** Write the current state to the URL. */
  commit: () => void
  /** Back to the defaults (not committed). */
  reset: () => void
} {
  const route = useRoute()
  const router = useRouter()
  const size = options.pageSize ?? DEFAULT_PAGE_SIZE
  const initial = readListQuery(route.query, defaults, size)

  const filters = ref({ ...initial.filters }) as Ref<F>
  const page = ref(initial.page)
  const pageSize = ref(initial.pageSize)
  const sort = ref(initial.sort)

  function commit(): void {
    const query = writeListQuery(
      route.query,
      defaults,
      { filters: filters.value, page: page.value, pageSize: pageSize.value, sort: sort.value },
      size,
    )
    void router.replace({ query })
  }

  function reset(): void {
    filters.value = { ...defaults }
    page.value = 1
    pageSize.value = size
    sort.value = null
  }

  return { filters, page, pageSize, sort, commit, reset }
}
