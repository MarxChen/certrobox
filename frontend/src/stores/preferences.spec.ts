import { createPinia, setActivePinia } from 'pinia'
import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest'
import { nextTick } from 'vue'

import { authApi, type Me, type UserPreferences } from '@/api/auth'

import { useAuthStore } from './auth'
import { DENSITY_STORAGE_KEY, THEME_STORAGE_KEY, usePreferencesStore } from './preferences'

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

function me(preferences: UserPreferences): Me {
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

  it('keeps choices in localStorage only when signed out', async () => {
    fakeColorScheme(false)
    const save = vi.spyOn(authApi, 'updatePreferences')
    const prefs = usePreferencesStore()

    await prefs.setTheme('dark')
    await prefs.setTableDensity('comfortable')
    await nextTick()

    expect(save).not.toHaveBeenCalled()
    expect(window.localStorage.getItem(THEME_STORAGE_KEY)).toBe('dark')
    expect(window.localStorage.getItem(DENSITY_STORAGE_KEY)).toBe('comfortable')
    expect(root.dataset.theme).toBe('dark')
    expect(root.dataset.density).toBe('comfortable')
  })

  it('adopts the account preferences on sign-in and saves changes to the account', async () => {
    fakeColorScheme(false)
    window.localStorage.setItem(THEME_STORAGE_KEY, 'light')
    const prefs = usePreferencesStore()
    const auth = useAuthStore()

    auth.me = me({ theme: 'dark', table_density: 'comfortable' })
    await nextTick()
    expect(prefs.theme).toBe('dark')
    expect(prefs.tableDensity).toBe('comfortable')
    expect(window.localStorage.getItem(THEME_STORAGE_KEY)).toBe('dark')

    const save = vi
      .spyOn(authApi, 'updatePreferences')
      .mockResolvedValue({ theme: 'dark', table_density: 'compact' })
    await prefs.setTableDensity('compact')
    expect(save).toHaveBeenCalledWith({ table_density: 'compact' })
    expect(auth.me.preferences).toEqual({ theme: 'dark', table_density: 'compact' })
    expect(prefs.tableDensity).toBe('compact')
  })

  it('keeps the local change when saving to the account fails', async () => {
    fakeColorScheme(false)
    const prefs = usePreferencesStore()
    useAuthStore().me = me({ theme: 'system', table_density: 'compact' })
    await nextTick()
    vi.spyOn(authApi, 'updatePreferences').mockRejectedValue(new Error('offline'))

    await expect(prefs.setTheme('dark')).rejects.toThrow('offline')
    expect(prefs.theme).toBe('dark')
    expect(root.dataset.theme).toBe('dark')
  })
})
