/**
 * Which roles an account may hold and where, mirroring validate_assignment_scope in
 * backend/app/auth/rbac.py. Only decides what the UI offers; the API checks again.
 */

import type { Role } from './permissions'

/** Roles a platform account (no tenant) or a tenant account may hold. */
export function roleChoicesFor(tenantId: string | null): Role[] {
  return tenantId === null
    ? ['system_admin', 'auditor']
    : ['tenant_admin', 'site_admin', 'operator', 'readonly', 'auditor']
}

/** Roles that must be given a site. */
export const SITE_REQUIRED: readonly Role[] = ['site_admin']
/** Roles that may be given a site (or the whole tenant). */
export const SITE_OPTIONAL: readonly Role[] = ['operator', 'readonly']

export function siteAllowed(role: Role | null): boolean {
  return role !== null && (SITE_REQUIRED.includes(role) || SITE_OPTIONAL.includes(role))
}

export function siteMissing(role: Role | null, siteId: string | null): boolean {
  return role !== null && SITE_REQUIRED.includes(role) && siteId === null
}
