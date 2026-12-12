import { createPinia, setActivePinia } from 'pinia'
import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest'
import { nextTick } from 'vue'

import { authApi, type Me, type UserPreferences } from '@/api/auth'

import { useAuthStore } from './auth'
import {
  DENSITY_STORAGE_KEY,
  SAVE_DELAY_MS,
  THEME_STORAGE_KEY,
  usePreferencesStore,
} from './preferences'

/** A controllable prefers-color-scheme query. */
function fakeColorScheme(dark: boolean): (matches: boolean) => void {
  const listeners: ((event: MediaQueryListEvent) => void)[] = []
  const query = {
    matches: dark,
    addEventListener: (_: string, fn: (event: MediaQueryListEvent) => void) => listeners.push(fn),
    removeEventListener: () => undefined,
  }
  vi.spyOn(window, 'matchMedia').mockReturnValue(query as unknown as MediaQueryList)
  return (matches) => {
    query.matches = matches
    for (const fn of listeners) fn({ matches } as MediaQueryListEvent)
  }
}

type PrefsInput = Omit<UserPreferences, 'sidebar_collapsed'> & { sidebar_collapsed?: boolean }

function me(input: PrefsInput): Me {
  const preferences: UserPreferences = { sidebar_collapsed: false, ...input }
  return {
    id: 'u1',
    username: 'alice',
    display_name: null,
    email: null,
    tenant_id: null,
    totp_enabled: false,
    must_change_password: false,
    can_edit_own_trusted_ips: false,
    roles: [],
    permissions: [],
    restriction: null,
    client_ip: null,
    preferences,
    password_expires_at: null,
    password_expiry_reminder: false,
    totp_required: false,
    account_type: 'local',
    session_idle_minutes: 30,
    session_idle_source: 'platform',
    session_idle_platform_minutes: 30,
  }
}

const root = document.documentElement

beforeEach(() => {
  setActivePinia(createPinia())
  window.localStorage.clear()
  delete root.dataset.theme
  delete root.dataset.density
})

afterEach(() => {
  vi.restoreAllMocks()
})

describe('preferences store', () => {
  it('follows the system color scheme by default', async () => {
    const setSystemDark = fakeColorScheme(true)
    const prefs = usePreferencesStore()
    expect(prefs.theme).toBe('system')
    expect(prefs.resolvedTheme).toBe('dark')
    expect(root.dataset.theme).toBe('dark')
    expect(root.dataset.density).toBe('compact')

    setSystemDark(false)
    await nextTick()
    expect(prefs.resolvedTheme).toBe('light')
    expect(root.dataset.theme).toBe('light')
  })

  it('reads valid stored values and ignores invalid ones', () => {
    fakeColorScheme(true)
    window.localStorage.setItem(THEME_STORAGE_KEY, 'light')
    window.localStorage.setItem(DENSITY_STORAGE_KEY, 'huge')
    const prefs = usePreferencesStore()
    expect(prefs.theme).toBe('light')
    expect(prefs.resolvedTheme).toBe('light')
    expect(prefs.tableDensity).toBe('compact')
  })

  it('only previews a theme when signed out: nothing is stored anywhere', async () => {
    fakeColorScheme(false)
    const save = vi.spyOn(authApi, 'updatePreferences')
    const prefs = usePreferencesStore()

    await prefs.setTheme('dark')
    await prefs.setTableDensity('comfortable')
    await nextTick()

    expect(save).not.toHaveBeenCalled()
    expect(window.localStorage.getItem(THEME_STORAGE_KEY)).toBeNull()
    expect(window.localStorage.getItem(DENSITY_STORAGE_KEY)).toBeNull()
    // The preview applies to this page.
    expect(root.dataset.theme).toBe('dark')
    expect(root.dataset.density).toBe('comfortable')

    // A reload (a new store) forgets it: back to following the system.
    setActivePinia(createPinia())
    expect(usePreferencesStore().theme).toBe('system')
  })

  it('signing in applies the account preference, not the preview, and saves nothing', async () => {
    fakeColorScheme(false)
    const save = vi.spyOn(authApi, 'updatePreferences')
    const prefs = usePreferencesStore()
    await prefs.setTheme('dark')

    useAuthStore().me = me({ theme: 'light', table_density: 'compact', tables: {} })
    await nextTick()
    expect(prefs.theme).toBe('light')
    expect(root.dataset.theme).toBe('light')
    expect(window.localStorage.getItem(THEME_STORAGE_KEY)).toBe('light')
    expect(save).not.toHaveBeenCalled()
  })

  it('keeps the last account preference after signing out, for the login page', async () => {
    fakeColorScheme(false)
    const prefs = usePreferencesStore()
    const auth = useAuthStore()
    auth.me = me({ theme: 'dark', table_density: 'comfortable', tables: {} })
    await nextTick()

    // A preview on the login page after signing out...
    auth.clear()
    await nextTick()
    expect(prefs.theme).toBe('dark')
    await prefs.setTheme('light')
    expect(prefs.theme).toBe('light')
    expect(window.localStorage.getItem(THEME_STORAGE_KEY)).toBe('dark')

    // ...is gone on the next visit, which shows the last account's preference.
    setActivePinia(createPinia())
    const next = usePreferencesStore()
    expect(next.theme).toBe('dark')
    expect(next.tableDensity).toBe('comfortable')
    expect(root.dataset.theme).toBe('dark')
  })

  it('drops a preview when the session ends', async () => {
    fakeColorScheme(false)
    window.localStorage.setItem(THEME_STORAGE_KEY, 'dark')
    const prefs = usePreferencesStore()
    const auth = useAuthStore()
    auth.me = me({ theme: 'dark', table_density: 'compact', tables: {} })
    await nextTick()
    auth.clear()
    await nextTick()
    await prefs.setTheme('light')
    auth.me = me({ theme: 'dark', table_density: 'compact', tables: {} })
    await nextTick()
    auth.clear()
    await nextTick()
    expect(prefs.theme).toBe('dark')
  })

  it('adopts the account preferences on sign-in and saves changes to the account', async () => {
    fakeColorScheme(false)
    window.localStorage.setItem(THEME_STORAGE_KEY, 'light')
    const prefs = usePreferencesStore()
    const auth = useAuthStore()

    auth.me = me({ theme: 'dark', table_density: 'comfortable', tables: {} })
    await nextTick()
    expect(prefs.theme).toBe('dark')
    expect(prefs.tableDensity).toBe('comfortable')
    expect(window.localStorage.getItem(THEME_STORAGE_KEY)).toBe('dark')

    const saved: UserPreferences = {
      theme: 'dark',
      table_density: 'compact',
      sidebar_collapsed: false,
      tables: {},
    }
    const save = vi.spyOn(authApi, 'updatePreferences').mockResolvedValue(saved)
    await prefs.setTableDensity('compact')
    expect(save).toHaveBeenCalledWith({ table_density: 'compact' })
    expect(auth.me.preferences).toEqual(saved)
    expect(prefs.tableDensity).toBe('compact')
  })

  it('saves the side menu state to the account only, applying it at once', async () => {
    fakeColorScheme(false)
    const prefs = usePreferencesStore()
    const auth = useAuthStore()
    auth.me = me({ theme: 'system', table_density: 'compact', tables: {} })
    expect(prefs.sidebarCollapsed).toBe(false)
    const save = vi.spyOn(authApi, 'updatePreferences').mockResolvedValue({
      theme: 'system',
      table_density: 'compact',
      sidebar_collapsed: true,
      tables: {},
    })
    const pending = prefs.setSidebarCollapsed(true)
    expect(prefs.sidebarCollapsed).toBe(true)
    await pending
    expect(save).toHaveBeenCalledWith({ sidebar_collapsed: true })
    // Only theme and density are mirrored locally (for the login page).
    const keys = Array.from({ length: window.localStorage.length }, (_, i) =>
      window.localStorage.key(i),
    )
    expect(keys.sort()).toEqual([DENSITY_STORAGE_KEY, THEME_STORAGE_KEY].sort())
  })

  it('applies table layouts at once and saves bursts of changes together', async () => {
    vi.useFakeTimers()
    try {
      fakeColorScheme(false)
      const prefs = usePreferencesStore()
      const auth = useAuthStore()
      auth.me = me({ theme: 'system', table_density: 'compact', tables: {} })
      const first = { columns: [{ key: 'ts', visible: true, export: true }], widths: {} }
      const second = { columns: [{ key: 'ts', visible: true, export: true }], widths: { ts: 300 } }
      const save = vi.spyOn(authApi, 'updatePreferences').mockResolvedValue({
        theme: 'system',
        table_density: 'compact',
        sidebar_collapsed: false,
        tables: { audit_log: second },
      })

      const a = prefs.setTableLayout('audit_log', first)
      expect(prefs.tableLayout('audit_log')).toEqual(first)
      const b = prefs.setTableLayout('audit_log', second)
      const c = prefs.setTableLayout('users', null)
      expect(prefs.tableLayout('audit_log')).toEqual(second)
      expect(save).not.toHaveBeenCalled()

      await vi.advanceTimersByTimeAsync(SAVE_DELAY_MS)
      await Promise.all([a, b, c])
      expect(save).toHaveBeenCalledTimes(1)
      expect(save).toHaveBeenCalledWith({ tables: { audit_log: second, users: null } })

      // Restoring the defaults applies at once too.
      const d = prefs.setTableLayout('audit_log', null)
      expect(prefs.tableLayout('audit_log')).toBeNull()
      await vi.advanceTimersByTimeAsync(SAVE_DELAY_MS)
      await d
    } finally {
      vi.useRealTimers()
    }
  })

  it('reports a failed table layout save to every caller of the burst', async () => {
    vi.useFakeTimers()
    try {
      fakeColorScheme(false)
      const prefs = usePreferencesStore()
      useAuthStore().me = me({ theme: 'system', table_density: 'compact', tables: {} })
      vi.spyOn(authApi, 'updatePreferences').mockRejectedValue(new Error('offline'))
      const layout = { columns: [], widths: {} }
      const a = prefs.setTableLayout('audit_log', layout)
      const b = prefs.setTableLayout('audit_log', layout)
      const settled = Promise.allSettled([a, b])
      await vi.advanceTimersByTimeAsync(SAVE_DELAY_MS)
      expect((await settled).map((r) => r.status)).toEqual(['rejected', 'rejected'])
      // The local change stays.
      expect(prefs.tableLayout('audit_log')).toEqual(layout)
    } finally {
      vi.useRealTimers()
    }
  })

  it('keeps the local change when saving to the account fails', async () => {
    fakeColorScheme(false)
    const prefs = usePreferencesStore()
    useAuthStore().me = me({ theme: 'system', table_density: 'compact', tables: {} })
    await nextTick()
    vi.spyOn(authApi, 'updatePreferences').mockRejectedValue(new Error('offline'))

    await expect(prefs.setTheme('dark')).rejects.toThrow('offline')
    expect(prefs.theme).toBe('dark')
    expect(root.dataset.theme).toBe('dark')
  })

  it('prints in the light theme without saving it, then restores the theme', async () => {
    fakeColorScheme(true)
    const auth = useAuthStore()
    auth.me = me({ theme: 'dark', table_density: 'compact', tables: {} })
    const prefs = usePreferencesStore()
    const save = vi.spyOn(authApi, 'updatePreferences')
    let themeWhilePrinting: string | undefined
    // happy-dom has no print().
    vi.stubGlobal('print', () => {
      themeWhilePrinting = root.dataset.theme
    })
    vi.spyOn(window, 'requestAnimationFrame').mockImplementation((cb) => {
      cb(0)
      return 0
    })
    await prefs.printInLightTheme()
    expect(themeWhilePrinting).toBe('light')
    window.dispatchEvent(new Event('afterprint'))
    await nextTick()
    expect(prefs.theme).toBe('dark')
    expect(root.dataset.theme).toBe('dark')
    expect(save).not.toHaveBeenCalled()
    vi.unstubAllGlobals()
  })
})
