/**
 * Personal UI preferences: theme (system / dark / light) and table density.
 *
 * The account's stored preferences are the source of truth; changes are saved to the backend.
 * localStorage only remembers the preferences of the last account that signed in on this
 * browser: written on sign-in and whenever that account changes them, kept after signing out.
 * The login page (and the first paint before /api/me answers) uses it, or "follow system" when
 * nothing is stored.
 *
 * Signed out, the theme switch is only a preview for this page: it is written neither to
 * localStorage nor to any account, and signing in applies the account's own preference.
 *
 * The resolved theme and density are written to `<html data-theme data-density>`, which
 * tokens.css and app.css key off.
 */

import { defineStore } from 'pinia'
import { computed, nextTick, ref, watch, watchEffect } from 'vue'

import {
  authApi,
  type TableDensity,
  type TableLayout,
  type ThemePreference,
  type TopologyZoom,
  type UserPreferences,
} from '@/api/auth'
import type { ThemeName } from '@/theme/tokens'

import { useAuthStore } from './auth'

export const THEME_PREFERENCES: readonly ThemePreference[] = ['system', 'dark', 'light']
export const TABLE_DENSITIES: readonly TableDensity[] = ['compact', 'comfortable']

export const THEME_STORAGE_KEY = 'crx.theme'
export const DENSITY_STORAGE_KEY = 'crx.tableDensity'
export const SAVE_DELAY_MS = 500

function readStored<T extends string>(key: string, allowed: readonly T[], fallback: T): T {
  try {
    const value = window.localStorage.getItem(key)
    return allowed.find((v) => v === value) ?? fallback
  } catch {
    return fallback
  }
}

function writeStored(key: string, value: string): void {
  try {
    window.localStorage.setItem(key, value)
  } catch {
    // Storage may be unavailable (private mode, blocked site data); the in-memory value still applies.
  }
}

export const usePreferencesStore = defineStore('preferences', () => {
  const auth = useAuthStore()

  const storedTheme = (): ThemePreference =>
    readStored(THEME_STORAGE_KEY, THEME_PREFERENCES, 'system')
  const storedDensity = (): TableDensity =>
    readStored(DENSITY_STORAGE_KEY, TABLE_DENSITIES, 'compact')

  const theme = ref<ThemePreference>(storedTheme())
  const tableDensity = ref<TableDensity>(storedDensity())

  // The store lives as long as the app, so the listener is never removed.
  const query = window.matchMedia('(prefers-color-scheme: dark)')
  const systemDark = ref(query.matches)
  query.addEventListener('change', (event) => {
    systemDark.value = event.matches
  })

  const resolvedTheme = computed<ThemeName>(() => {
    if (theme.value === 'system') return systemDark.value ? 'dark' : 'light'
    return theme.value
  })

  watchEffect(() => {
    const root = document.documentElement
    root.dataset.theme = resolvedTheme.value
    root.dataset.density = tableDensity.value
  })

  function adopt(prefs: UserPreferences): void {
    theme.value = prefs.theme
    tableDensity.value = prefs.table_density
    writeStored(THEME_STORAGE_KEY, prefs.theme)
    writeStored(DENSITY_STORAGE_KEY, prefs.table_density)
  }

  // Signing in (or reloading /api/me) applies the account's stored preferences.
  watch(
    () => auth.me?.preferences,
    (prefs) => {
      if (prefs) adopt(prefs)
    },
    { immediate: true },
  )

  // Signing out drops any preview and returns to the last account's stored preferences.
  watch(
    () => auth.me === null,
    (signedOut) => {
      if (!signedOut) return
      theme.value = storedTheme()
      tableDensity.value = storedDensity()
    },
  )

  /** Signed in: save to the account and remember locally. Signed out: a preview only. */
  async function save(
    changes: Partial<Pick<UserPreferences, 'theme' | 'table_density'>>,
  ): Promise<void> {
    const me = auth.me
    if (!me) return
    if (changes.theme) writeStored(THEME_STORAGE_KEY, changes.theme)
    if (changes.table_density) writeStored(DENSITY_STORAGE_KEY, changes.table_density)
    me.preferences = await authApi.updatePreferences(changes)
  }

  async function setTheme(value: ThemePreference): Promise<void> {
    theme.value = value
    await save({ theme: value })
  }

  async function setTableDensity(value: TableDensity): Promise<void> {
    tableDensity.value = value
    await save({ table_density: value })
  }

  /**
   * Print the page in the light theme (paper is white, M3-Q08): the theme changes for the
   * print only, is never saved, and comes back when the print dialog closes.
   */
  async function printInLightTheme(): Promise<void> {
    const before = theme.value
    let restored = false
    const restore = () => {
      if (restored) return
      restored = true
      theme.value = before
    }
    theme.value = 'light'
    await nextTick()
    await new Promise<void>((resolve) => requestAnimationFrame(() => resolve()))
    window.addEventListener('afterprint', restore, { once: true })
    try {
      window.print()
    } finally {
      // Browsers whose print() returns at once fire afterprint later; the others already did.
      setTimeout(restore, 60_000)
    }
  }

  // --- side menu ------------------------------------------------------------------------

  /** The account's choice for wide screens (narrow screens always start collapsed). */
  const sidebarCollapsed = computed(() => auth.me?.preferences.sidebar_collapsed ?? false)

  /** Applies at once and is saved to the account; kept only there, not in localStorage. */
  async function setSidebarCollapsed(value: boolean): Promise<void> {
    const me = auth.me
    if (!me) return
    me.preferences = { ...me.preferences, sidebar_collapsed: value }
    await authApi.updatePreferences({ sidebar_collapsed: value })
  }

  // --- certificate topology ---------------------------------------------------------------

  /** How the topology opens (M5 WP-2f K-1); "fit" when never chosen. */
  const topologyZoom = computed<TopologyZoom>(() => auth.me?.preferences.topology_zoom ?? 'fit')

  /** Applies at once and is saved to the account. */
  async function setTopologyZoom(value: TopologyZoom): Promise<void> {
    const me = auth.me
    if (!me) return
    me.preferences = { ...me.preferences, topology_zoom: value }
    await authApi.updatePreferences({ topology_zoom: value })
  }

  // --- table layouts (column order, visibility, widths) --------------------------------

  /** Stored layout of a list, or null for its defaults. Only kept on the account. */
  function tableLayout(key: string): TableLayout | null {
    return auth.me?.preferences.tables?.[key] ?? null
  }

  // Dragging a column or its border produces many changes; they are saved together once
  // the changes stop for SAVE_DELAY_MS.
  const pendingTables = new Map<string, TableLayout | null>()
  let saveTimer: ReturnType<typeof setTimeout> | null = null
  let waiters: { resolve: () => void; reject: (error: unknown) => void }[] = []

  async function flushTables(): Promise<void> {
    saveTimer = null
    const changes = Object.fromEntries(pendingTables)
    const settled = waiters
    pendingTables.clear()
    waiters = []
    try {
      // The local copy already holds these (and possibly newer) changes, so the response is
      // not copied back over it.
      if (auth.me && Object.keys(changes).length) await authApi.updatePreferences({ tables: changes })
      for (const w of settled) w.resolve()
    } catch (error) {
      for (const w of settled) w.reject(error)
    }
  }

  /** Apply at once; saved to the account shortly after (`null` restores the defaults). */
  function setTableLayout(key: string, layout: TableLayout | null): Promise<void> {
    const me = auth.me
    if (!me) return Promise.resolve()
    const tables = { ...(me.preferences.tables ?? {}) }
    if (layout === null) delete tables[key]
    else tables[key] = layout
    me.preferences = { ...me.preferences, tables }
    pendingTables.set(key, layout)
    if (saveTimer !== null) clearTimeout(saveTimer)
    saveTimer = setTimeout(() => void flushTables(), SAVE_DELAY_MS)
    return new Promise((resolve, reject) => waiters.push({ resolve, reject }))
  }

  return {
    theme,
    tableDensity,
    resolvedTheme,
    setTheme,
    setTableDensity,
    printInLightTheme,
    sidebarCollapsed,
    setSidebarCollapsed,
    topologyZoom,
    setTopologyZoom,
    tableLayout,
    setTableLayout,
  }
})
