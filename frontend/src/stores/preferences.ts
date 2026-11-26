/**
 * Personal UI preferences: theme (system / dark / light) and table density.
 *
 * Signed in, the account's stored preferences win and changes are saved to the backend.
 * The last choice is also kept in localStorage, so the login page (and the first paint
 * before /api/me answers) uses it too. The resolved theme and density are written to
 * `<html data-theme data-density>`, which tokens.css and app.css key off.
 */

import { defineStore } from 'pinia'
import { computed, ref, watch, watchEffect } from 'vue'

import {
  authApi,
  type TableDensity,
  type TableLayout,
  type ThemePreference,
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

  const theme = ref<ThemePreference>(readStored(THEME_STORAGE_KEY, THEME_PREFERENCES, 'system'))
  const tableDensity = ref<TableDensity>(
    readStored(DENSITY_STORAGE_KEY, TABLE_DENSITIES, 'compact'),
  )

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

  /** Save to the account when signed in; the local change applies either way. */
  async function save(changes: Partial<Omit<UserPreferences, 'tables'>>): Promise<void> {
    const me = auth.me
    if (!me) return
    me.preferences = await authApi.updatePreferences(changes)
  }

  async function setTheme(value: ThemePreference): Promise<void> {
    theme.value = value
    writeStored(THEME_STORAGE_KEY, value)
    await save({ theme: value })
  }

  async function setTableDensity(value: TableDensity): Promise<void> {
    tableDensity.value = value
    writeStored(DENSITY_STORAGE_KEY, value)
    await save({ table_density: value })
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
    tableLayout,
    setTableLayout,
  }
})
