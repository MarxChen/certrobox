/**
 * Client-side permission checks, mirroring `Principal` in backend/app/auth/principal.py.
 *
 * These only decide what the UI offers. The API enforces every check again and is the only
 * authority: a hidden button is a convenience, never a control.
 *
 * Scope of a grant that gives permission `p`:
 * - platform grant (tenant_id null): every tenant and site;
 * - tenant-wide grant (site_id null): everything in that tenant;
 * - site grant: that site, plus tenant-level objects of its tenant.
 */

export const ROLES = [
  'system_admin',
  'tenant_admin',
  'site_admin',
  'operator',
  'readonly',
  'auditor',
] as const
export type Role = (typeof ROLES)[number]

export type Permission =
  | 'tenant.create'
  | 'tenant.delete'
  | 'tenant.read'
  | 'tenant.update'
  | 'site.create'
  | 'site.delete'
  | 'site.read'
  | 'site.update'
  | 'user.read'
  | 'user.manage'
  | 'trusted_ip.manage'
  | 'password_policy.manage'
  | 'idp.manage'
  | 'audit.read'
  | 'settings.manage'
  | 'cert.read'
  | 'cert.write'
  | 'cert.key_download'
  | 'push.execute'
  | 'target.manage'
  | 'inspect.run'
  | 'inspect.read'
  | 'policy.manage'

export interface ScopedGrant {
  role: Role
  tenant_id: string | null
  site_id: string | null
  permissions: readonly Permission[]
}

/** What a check is about. Omit both for "anywhere" (e.g. whether to show a menu item). */
export interface Scope {
  /** Tenant of the object; null means a platform-level object (e.g. a platform account). */
  tenantId?: string | null
  siteId?: string
}

function grantsFor(grants: readonly ScopedGrant[], perm: Permission): ScopedGrant[] {
  return grants.filter((g) => g.permissions.includes(perm))
}

export function isPlatformFor(grants: readonly ScopedGrant[], perm: Permission): boolean {
  return grantsFor(grants, perm).some((g) => g.tenant_id === null)
}

/** Tenants where `perm` applies to tenant-level objects (site grants included). */
export function tenantIdsFor(grants: readonly ScopedGrant[], perm: Permission): Set<string> {
  const ids = new Set<string>()
  for (const g of grantsFor(grants, perm)) if (g.tenant_id !== null) ids.add(g.tenant_id)
  return ids
}

/** Whether `perm` is held anywhere at all. */
export function canAny(grants: readonly ScopedGrant[], perm: Permission): boolean {
  return grantsFor(grants, perm).length > 0
}

/** `can_platform` / `can_tenant` / `can_site` of the backend, chosen by the scope given. */
export function can(
  grants: readonly ScopedGrant[],
  perm: Permission,
  scope: Scope | 'platform',
): boolean {
  if (isPlatformFor(grants, perm)) return true
  if (scope === 'platform') return false
  const { tenantId, siteId } = scope
  if (tenantId === undefined || tenantId === null) return false
  const held = grantsFor(grants, perm)
  if (siteId === undefined) {
    return held.some((g) => g.tenant_id === tenantId)
  }
  return held.some(
    (g) => g.tenant_id === tenantId && (g.site_id === null || g.site_id === siteId),
  )
}

/**
 * `can_change` of backend/app/certs/scope.py (M2-Q08 C-1, rule A): a certificate linked to
 * `siteIds` may be changed with a platform or tenant-wide grant, or with Site grants covering
 * every one of its Sites. A shared certificate (no Site) needs a tenant-wide grant.
 */
export function canChangeCertificate(
  grants: readonly ScopedGrant[],
  perm: Permission,
  tenantId: string,
  siteIds: readonly string[],
): boolean {
  if (isPlatformFor(grants, perm)) return true
  const held = grantsFor(grants, perm).filter((g) => g.tenant_id === tenantId)
  if (held.some((g) => g.site_id === null)) return true
  const sites = new Set(held.map((g) => g.site_id))
  return siteIds.length > 0 && siteIds.every((id) => sites.has(id))
}
