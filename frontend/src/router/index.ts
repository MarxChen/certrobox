import { createRouter, createWebHistory, type RouteLocationRaw } from 'vue-router'

import { setUnauthorizedHandler } from '@/api/client'
import { useAuthStore } from '@/stores/auth'
import HomeView from '@/views/HomeView.vue'
import LoginView from '@/views/LoginView.vue'

declare module 'vue-router' {
  interface RouteMeta {
    /** Reachable without signing in. */
    public?: boolean
  }
}

export const router = createRouter({
  history: createWebHistory(),
  routes: [
    { path: '/', name: 'home', component: HomeView },
    { path: '/login', name: 'login', component: LoginView, meta: { public: true } },
    // Lazy-loaded: keeps the QR code library out of the initial bundle.
    { path: '/account', name: 'account', component: () => import('@/views/AccountView.vue') },
    {
      path: '/account/totp',
      name: 'totp-setup',
      component: () => import('@/views/TotpSetupView.vue'),
    },
  ],
})

router.beforeEach(async (to): Promise<RouteLocationRaw | true> => {
  const auth = useAuthStore()
  const me = await auth.ensureLoaded()
  if (to.meta.public) {
    return me && to.name === 'login' ? { name: 'home' } : true
  }
  if (!me) {
    return { name: 'login', query: to.fullPath === '/' ? {} : { redirect: to.fullPath } }
  }
  // A restricted session may only complete the pending step (the API enforces this too).
  if (me.restriction === 'totp_enrollment_required' && to.name !== 'totp-setup') {
    return { name: 'totp-setup' }
  }
  if (me.restriction === 'password_change_required' && to.name !== 'account') {
    return { name: 'account' }
  }
  return true
})

setUnauthorizedHandler(() => {
  const auth = useAuthStore()
  auth.clear()
  const current = router.currentRoute.value
  if (!current.meta.public) {
    void router.replace({ name: 'login', query: { redirect: current.fullPath } })
  }
})
