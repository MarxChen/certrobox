import { defineStore } from 'pinia'
import { computed, ref } from 'vue'

import { authApi, type Me } from '@/api/auth'
import { ApiError } from '@/api/client'
import {
  can as canIn,
  canAny as canAnyIn,
  canChangeCertificate,
  isPlatformFor,
  type Permission,
  type Scope,
} from '@/auth/permissions'

export const useAuthStore = defineStore('auth', () => {
  const me = ref<Me | null>(null)
  const loaded = ref(false)

  const isAuthenticated = computed(() => me.value !== null)
  const restriction = computed(() => me.value?.restriction ?? null)
  const grants = computed(() => me.value?.roles ?? [])

  /** UI-only permission checks; see src/auth/permissions.ts. */
  function can(perm: Permission, scope: Scope | 'platform'): boolean {
    return canIn(grants.value, perm, scope)
  }

  function canAny(perm: Permission): boolean {
    return canAnyIn(grants.value, perm)
  }

  function isPlatform(perm: Permission): boolean {
    return isPlatformFor(grants.value, perm)
  }

  function canChangeCert(perm: Permission, tenantId: string, siteIds: readonly string[]): boolean {
    return canChangeCertificate(grants.value, perm, tenantId, siteIds)
  }

  /** Load the current account; resolves to null when not signed in. */
  async function refresh(): Promise<Me | null> {
    try {
      me.value = await authApi.me()
    } catch (error) {
      if (!(error instanceof ApiError) || error.status !== 401) throw error
      me.value = null
    } finally {
      loaded.value = true
    }
    return me.value
  }

  async function ensureLoaded(): Promise<Me | null> {
    return loaded.value ? me.value : refresh()
  }

  async function logout(): Promise<void> {
    try {
      await authApi.logout()
    } finally {
      clear()
    }
  }

  /** Forget the session locally (it was revoked, expired, or the password changed). */
  function clear(): void {
    me.value = null
    loaded.value = true
  }

  return {
    me,
    loaded,
    isAuthenticated,
    restriction,
    can,
    canAny,
    isPlatform,
    canChangeCert,
    refresh,
    ensureLoaded,
    logout,
    clear,
  }
})
