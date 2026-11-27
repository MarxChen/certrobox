/**
 * Page hierarchy for the breadcrumb: each route's `meta.parent` names the route one level up,
 * and `meta.title` is the i18n key of its default label. Pages with a dynamic name (a
 * customer, an account) supply it at runtime through the breadcrumb store.
 *
 * Pure functions over route records, shared by the app shell and the tests.
 */

import type { RouteRecordNormalized } from 'vue-router'

/** The records from the top level down to `name` (empty when `name` is unknown). */
export function trailOf(
  records: readonly RouteRecordNormalized[],
  name: string,
): RouteRecordNormalized[] {
  const byName = new Map(
    records.filter((r) => r.name !== undefined).map((r) => [String(r.name), r]),
  )
  const out: RouteRecordNormalized[] = []
  const seen = new Set<string>()
  let current: string | undefined = name
  // A cycle stops the walk; pages.spec.ts checks the real routes have none.
  while (current !== undefined && !seen.has(current)) {
    seen.add(current)
    const record = byName.get(current)
    if (!record) break
    out.unshift(record)
    current = record.meta.parent
  }
  return out
}

/** Whether following `meta.parent` from `name` ever returns to a route already visited. */
export function hasCycle(records: readonly RouteRecordNormalized[], name: string): boolean {
  const byName = new Map(
    records.filter((r) => r.name !== undefined).map((r) => [String(r.name), r]),
  )
  const seen = new Set<string>()
  let current: string | undefined = name
  while (current !== undefined) {
    if (seen.has(current)) return true
    seen.add(current)
    current = byName.get(current)?.meta.parent
  }
  return false
}
