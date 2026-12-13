/**
 * Global search in the top bar (UI v2 WP-5, DS GlobalSearch): debounced requests where only
 * the newest answer counts, and the grouped results flattened into one list for the keyboard
 * (up / down move, Enter opens). Each group ends with "view all", which opens the group's list
 * with the same words (`?q=`).
 */
import { computed, ref, type Ref } from 'vue'
import type { RouteLocationRaw } from 'vue-router'

import type { ExpiryStatus } from '@/api/certificates'
import { SEARCH_MIN_LENGTH, type SearchResult } from '@/api/search'

export const SEARCH_DELAY_MS = 250

export type SearchGroup = 'certificates' | 'targets' | 'organizations'
export const SEARCH_GROUPS: readonly SearchGroup[] = ['certificates', 'targets', 'organizations']

export interface SearchEntry {
  key: string
  group: SearchGroup
  to: RouteLocationRaw
  /** A result row; null for the group's "view all" row. */
  title: string | null
  subtitle: string
  status?: ExpiryStatus
  /** Tenant or Site, for the organization rows. */
  orgKind?: 'tenant' | 'site'
  /** The group's total, on its "view all" row. */
  total?: number
}

const LIST_ROUTE: Record<SearchGroup, string> = {
  certificates: 'certificates',
  targets: 'targets',
  organizations: 'tenants',
}

/** The rows of every non-empty group, each group followed by its "view all" row. */
export function searchEntries(result: SearchResult): SearchEntry[] {
  const groups: Record<SearchGroup, SearchEntry[]> = {
    certificates: result.certificates.items.map((c) => ({
      key: `certificates:${c.id}`,
      group: 'certificates',
      to: { name: 'certificate-detail', params: { id: c.id } },
      title: c.name,
      subtitle: c.subject_dn ?? '',
      status: c.expiry_status,
    })),
    targets: result.targets.items.map((x) => ({
      key: `targets:${x.id}`,
      group: 'targets',
      to: { name: 'target-detail', params: { id: x.id } },
      title: x.name,
      subtitle: `${x.host}:${x.port} · ${x.site_name}`,
    })),
    organizations: (result.organizations?.items ?? []).map((o) => ({
      key: `organizations:${o.kind}:${o.id}`,
      group: 'organizations',
      // A Site opens its tenant (the Sites are listed there).
      to: { name: 'tenant-detail', params: { id: o.tenant_id } },
      title: o.name,
      subtitle: o.tenant_name ?? '',
      orgKind: o.kind,
    })),
  }
  const totals: Record<SearchGroup, number> = {
    certificates: result.certificates.total,
    targets: result.targets.total,
    organizations: result.organizations?.total ?? 0,
  }
  const entries: SearchEntry[] = []
  for (const group of SEARCH_GROUPS) {
    if (groups[group].length === 0) continue
    entries.push(...groups[group], {
      key: `${group}:all`,
      group,
      to: { name: LIST_ROUTE[group], query: { q: result.q } },
      title: null,
      subtitle: '',
      total: totals[group],
    })
  }
  return entries
}

/** Words worth sending: trimmed, at least SEARCH_MIN_LENGTH characters. */
export function searchable(text: string): string | null {
  const words = text.trim()
  return words.length >= SEARCH_MIN_LENGTH ? words : null
}

/** The "/" shortcut applies unless the person is typing somewhere. */
export function isTypingTarget(target: EventTarget | null): boolean {
  if (!(target instanceof HTMLElement)) return false
  if (target.isContentEditable) return true
  return ['INPUT', 'TEXTAREA', 'SELECT'].includes(target.tagName)
}

export interface GlobalSearch {
  text: Ref<string>
  result: Ref<SearchResult | null>
  entries: Ref<SearchEntry[]>
  loading: Ref<boolean>
  failed: Ref<boolean>
  active: Ref<number>
  /** Called on every keystroke: schedules the request, or clears the results. */
  input: (value: string) => void
  move: (delta: number) => void
  current: () => SearchEntry | null
  clear: () => void
}

export function useGlobalSearch(
  fetch: (q: string) => Promise<SearchResult>,
  delay = SEARCH_DELAY_MS,
): GlobalSearch {
  const text = ref('')
  const result = ref<SearchResult | null>(null)
  const loading = ref(false)
  const failed = ref(false)
  const active = ref(-1)
  const entries = computed(() => (result.value ? searchEntries(result.value) : []))
  let timer: ReturnType<typeof setTimeout> | null = null
  // Only the newest request may set the results.
  let sequence = 0

  function cancel(): void {
    if (timer !== null) clearTimeout(timer)
    timer = null
  }

  async function run(q: string, mine: number): Promise<void> {
    try {
      const found = await fetch(q)
      if (mine !== sequence) return
      result.value = found
      failed.value = false
      active.value = -1
    } catch {
      if (mine !== sequence) return
      result.value = null
      failed.value = true
    } finally {
      if (mine === sequence) loading.value = false
    }
  }

  function input(value: string): void {
    text.value = value
    cancel()
    sequence += 1
    const q = searchable(value)
    if (q === null) {
      result.value = null
      loading.value = false
      failed.value = false
      active.value = -1
      return
    }
    const mine = sequence
    loading.value = true
    timer = setTimeout(() => {
      timer = null
      void run(q, mine)
    }, delay)
  }

  function move(delta: number): void {
    const count = entries.value.length
    if (count === 0) return
    active.value = active.value < 0 && delta < 0 ? count - 1 : (active.value + delta + count) % count
  }

  function current(): SearchEntry | null {
    return entries.value[active.value] ?? null
  }

  function clear(): void {
    input('')
  }

  return { text, result, entries, loading, failed, active, input, move, current, clear }
}
