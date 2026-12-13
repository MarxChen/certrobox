import {
  createRouter,
  createWebHistory,
  type RouteLocationNormalized,
  type RouteLocationRaw,
  type Router,
  type RouteRecordRaw,
  type RouterHistory,
} from 'vue-router'

import { setUnauthorizedHandler } from '@/api/client'
import type { Permission } from '@/auth/permissions'
import { useAuthStore } from '@/stores/auth'
import HomeView from '@/views/HomeView.vue'
import LoginView from '@/views/LoginView.vue'

import { isChunkLoadError, pendingStepRoute } from './navigation'

declare module 'vue-router' {
  interface RouteMeta {
    /** Reachable without signing in. */
    public?: boolean
    /** Held anywhere (UI only; the API checks the actual scope). */
    permission?: Permission
    /** i18n key of the page's label (menu item, breadcrumb). Every page has one. */
    title?: string
    /** Route name one level up; every page outside the side menu names one (breadcrumbs.ts). */
    parent?: string
  }
}

export const routes: RouteRecordRaw[] = [
  { path: '/', name: 'home', component: HomeView, meta: { title: 'nav.home' } },
  {
    path: '/login',
    name: 'login',
    component: LoginView,
    meta: { public: true, title: 'login.title' },
  },
  // SSO callbacks land here with a one-time ticket in the URL fragment (same login page).
  {
    path: '/login/sso',
    name: 'login-sso',
    component: LoginView,
    meta: { public: true, title: 'login.title' },
  },
  // Lazy-loaded: keeps the QR code library out of the initial bundle.
  {
    path: '/account',
    name: 'account',
    component: () => import('@/views/AccountView.vue'),
    meta: { title: 'nav.account' },
  },
  {
    path: '/account/totp',
    name: 'totp-setup',
    component: () => import('@/views/TotpSetupView.vue'),
    meta: { title: 'totp.title', parent: 'account' },
  },
  {
    path: '/certificates',
    name: 'certificates',
    component: () => import('@/views/certificates/CertificatesView.vue'),
    meta: { permission: 'cert.read', title: 'nav.certificates' },
  },
  {
    path: '/certificates/new/import',
    name: 'certificate-import',
    component: () => import('@/views/certificates/CertificateCreateView.vue'),
    props: { kind: 'import' },
    meta: { permission: 'cert.write', title: 'certs.create.titles.import', parent: 'certificates' },
  },
  {
    path: '/certificates/new/self-signed',
    name: 'certificate-self-signed',
    component: () => import('@/views/certificates/CertificateCreateView.vue'),
    props: { kind: 'self_signed' },
    meta: {
      permission: 'cert.write',
      title: 'certs.create.titles.self_signed',
      parent: 'certificates',
    },
  },
  {
    path: '/certificates/new/csr',
    name: 'certificate-csr',
    component: () => import('@/views/certificates/CertificateCreateView.vue'),
    props: { kind: 'csr' },
    meta: { permission: 'cert.write', title: 'certs.create.titles.csr', parent: 'certificates' },
  },
  {
    path: '/certificates/:id',
    name: 'certificate-detail',
    component: () => import('@/views/certificates/CertificateDetailView.vue'),
    props: true,
    meta: { permission: 'cert.read', title: 'certs.detail', parent: 'certificates' },
  },
  // UI v2 WP-4: read-only canvas; Vue Flow is loaded with this page only.
  {
    path: '/topology',
    name: 'topology',
    component: () => import('@/views/topology/TopologyView.vue'),
    meta: { permission: 'cert.read', title: 'nav.topology' },
  },
  {
    path: '/push/targets',
    name: 'targets',
    component: () => import('@/views/push/TargetsView.vue'),
    meta: { permission: 'cert.read', title: 'nav.targets' },
  },
  {
    path: '/push/targets/:id',
    name: 'target-detail',
    component: () => import('@/views/push/TargetDetailView.vue'),
    props: true,
    meta: { permission: 'cert.read', title: 'targets.detail', parent: 'targets' },
  },
  {
    path: '/push/jobs',
    name: 'push-jobs',
    component: () => import('@/views/push/PushJobsView.vue'),
    meta: { permission: 'cert.read', title: 'nav.pushJobs' },
  },
  {
    path: '/push/jobs/:id',
    name: 'push-job-detail',
    component: () => import('@/views/push/PushJobDetailView.vue'),
    props: true,
    meta: { permission: 'cert.read', title: 'push.detail.title', parent: 'push-jobs' },
  },
  {
    path: '/admin/tenants',
    name: 'tenants',
    component: () => import('@/views/admin/TenantsView.vue'),
    meta: { permission: 'tenant.read', title: 'nav.tenants' },
  },
  {
    path: '/admin/tenants/:id',
    name: 'tenant-detail',
    component: () => import('@/views/admin/TenantDetailView.vue'),
    props: true,
    meta: { permission: 'tenant.read', title: 'tenants.detail', parent: 'tenants' },
  },
  {
    path: '/admin/users',
    name: 'users',
    component: () => import('@/views/admin/UsersView.vue'),
    meta: { permission: 'user.read', title: 'users.localAccounts' },
  },
  // External account sources (SAML / OIDC), next to the local accounts in the 使用者 menu
  // group. Before /admin/users/:id so "sources" is never taken for an account id.
  {
    path: '/admin/users/sources',
    name: 'user-sources',
    component: () => import('@/views/admin/IdentitySourcesView.vue'),
    meta: { permission: 'idp.manage', title: 'idp.title' },
  },
  {
    path: '/admin/users/sources/:idpId',
    name: 'user-source-detail',
    component: () => import('@/views/admin/IdentitySourceDetailView.vue'),
    props: true,
    meta: { permission: 'idp.manage', title: 'idp.detail', parent: 'user-sources' },
  },
  {
    path: '/admin/users/:id',
    name: 'user-detail',
    component: () => import('@/views/admin/UserDetailView.vue'),
    props: true,
    meta: { permission: 'user.read', title: 'users.detail', parent: 'users' },
  },
  {
    path: '/admin/password-policies',
    name: 'password-policies',
    component: () => import('@/views/admin/PasswordPoliciesView.vue'),
    meta: { permission: 'password_policy.manage', title: 'nav.passwordPolicies' },
  },
  {
    path: '/admin/audit',
    name: 'audit',
    component: () => import('@/views/admin/AuditLogView.vue'),
    meta: { permission: 'audit.read', title: 'nav.audit' },
  },
  {
    path: '/admin/settings',
    name: 'settings',
    component: () => import('@/views/admin/SettingsView.vue'),
    meta: { permission: 'settings.manage', title: 'nav.settings' },
  },
  // Trust stores (M3 WP-1): visible to everyone with certificate access; updating, uploading
  // and switching versions need settings.manage (checked by the API).
  {
    path: '/admin/trust-stores',
    name: 'trust-stores',
    component: () => import('@/views/admin/TrustStoresView.vue'),
    meta: { permission: 'cert.read', title: 'nav.trustStores' },
  },
  {
    path: '/admin/trust-stores/:platform',
    name: 'trust-store-detail',
    component: () => import('@/views/admin/TrustStoreDetailView.vue'),
    props: true,
    meta: { permission: 'cert.read', title: 'trustStores.detail', parent: 'trust-stores' },
  },
  // Inspection (M3 WP-6a). "new" comes before ":id" so it is never taken for a result id.
  {
    path: '/inspections/new',
    name: 'inspection-new',
    component: () => import('@/views/inspection/InspectionNewView.vue'),
    meta: { permission: 'inspect.run', title: 'inspection.newTitle' },
  },
  {
    path: '/inspections',
    name: 'inspections',
    component: () => import('@/views/inspection/InspectionsView.vue'),
    meta: { permission: 'inspect.read', title: 'inspection.listTitle' },
  },
  // Before ":id" for the same reason (M3 WP-6b).
  {
    path: '/inspections/policies',
    name: 'replacement-policies',
    component: () => import('@/views/inspection/ReplacementPoliciesView.vue'),
    meta: { permission: 'inspect.read', title: 'replacementPolicies.title' },
  },
  {
    path: '/inspections/:id',
    name: 'inspection-result',
    component: () => import('@/views/inspection/InspectionResultView.vue'),
    props: true,
    meta: { permission: 'inspect.read', title: 'inspection.resultTitle', parent: 'inspections' },
  },
  {
    path: '/forbidden',
    name: 'forbidden',
    component: () => import('@/views/ForbiddenView.vue'),
    meta: { title: 'forbidden.title' },
  },
  { path: '/:pathMatch(.*)*', redirect: { name: 'home' } },
]

async function guard(to: RouteLocationNormalized): Promise<RouteLocationRaw | true> {
  const auth = useAuthStore()
  const me = await auth.ensureLoaded()
  if (to.meta.public) {
    return me && to.name === 'login' ? { name: 'home' } : true
  }
  if (!me) {
    return { name: 'login', query: to.fullPath === '/' ? {} : { redirect: to.fullPath } }
  }
  // A restricted session may only complete the pending step (the API enforces this too).
  const pending = pendingStepRoute(me)
  if (pending !== null && to.name !== pending) return { name: pending }
  if (to.meta.permission && !auth.canAny(to.meta.permission)) {
    return { name: 'forbidden' }
  }
  return true
}

/** The app router with its navigation guard (tests pass a memory history). */
export function createAppRouter(history: RouterHistory = createWebHistory()): Router {
  const router = createRouter({ history, routes })
  router.beforeEach(guard)
  router.onError((error, to) => {
    if (isChunkLoadError(error)) window.location.assign(to.fullPath)
  })
  return router
}

export const router = createAppRouter()

setUnauthorizedHandler((code) => {
  const auth = useAuthStore()
  auth.clear()
  const current = router.currentRoute.value
  if (!current.meta.public) {
    // The login page says why when the session timed out (idle or absolute limit).
    const reason = code === 'session_expired' ? { reason: code } : {}
    void router.replace({ name: 'login', query: { redirect: current.fullPath, ...reason } })
  }
})
