import { createRouter, createWebHistory, type RouteLocationRaw } from 'vue-router'

import { setUnauthorizedHandler } from '@/api/client'
import type { Permission } from '@/auth/permissions'
import { useAuthStore } from '@/stores/auth'
import HomeView from '@/views/HomeView.vue'
import LoginView from '@/views/LoginView.vue'

declare module 'vue-router' {
  interface RouteMeta {
    /** Reachable without signing in. */
    public?: boolean
    /** Held anywhere (UI only; the API checks the actual scope). */
    permission?: Permission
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
    {
      path: '/admin/tenants',
      name: 'tenants',
      component: () => import('@/views/admin/TenantsView.vue'),
      meta: { permission: 'tenant.read' },
    },
    {
      path: '/admin/tenants/:id',
      name: 'tenant-detail',
      component: () => import('@/views/admin/TenantDetailView.vue'),
      props: true,
      meta: { permission: 'tenant.read' },
    },
    {
      path: '/admin/users',
      name: 'users',
      component: () => import('@/views/admin/UsersView.vue'),
      meta: { permission: 'user.read' },
    },
    {
      path: '/admin/users/:id',
      name: 'user-detail',
      component: () => import('@/views/admin/UserDetailView.vue'),
      props: true,
      meta: { permission: 'user.read' },
    },
    {
      path: '/admin/password-policies',
      name: 'password-policies',
      component: () => import('@/views/admin/PasswordPoliciesView.vue'),
      meta: { permission: 'password_policy.manage' },
    },
    {
      path: '/admin/audit',
      name: 'audit',
      component: () => import('@/views/admin/AuditLogView.vue'),
      meta: { permission: 'audit.read' },
    },
    {
      path: '/admin/settings',
      name: 'settings',
      component: () => import('@/views/admin/SettingsView.vue'),
      meta: { permission: 'settings.manage' },
    },
    { path: '/forbidden', name: 'forbidden', component: () => import('@/views/ForbiddenView.vue') },
    { path: '/:pathMatch(.*)*', redirect: { name: 'home' } },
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
  if (to.meta.permission && !auth.canAny(to.meta.permission)) {
    return { name: 'forbidden' }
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
