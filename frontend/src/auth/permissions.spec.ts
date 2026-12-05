import { describe, expect, it } from 'vitest'

import {
  can,
  canAny,
  canChangeCertificate,
  isPlatformFor,
  tenantIdsFor,
  type ScopedGrant,
} from './permissions'

const T1 = 'tenant-1'
const T2 = 'tenant-2'
const S1 = 'site-1' // in T1
const S2 = 'site-2' // in T1

const platformAdmin: ScopedGrant = {
  role: 'system_admin',
  tenant_id: null,
  site_id: null,
  permissions: ['tenant.create', 'tenant.read', 'site.update', 'user.manage', 'audit.read'],
}
const tenantAdmin: ScopedGrant = {
  role: 'tenant_admin',
  tenant_id: T1,
  site_id: null,
  permissions: ['tenant.read', 'site.create', 'site.update', 'user.manage', 'audit.read'],
}
const siteAdmin: ScopedGrant = {
  role: 'site_admin',
  tenant_id: T1,
  site_id: S1,
  permissions: ['tenant.read', 'site.read', 'site.update'],
}
const tenantAuditor: ScopedGrant = {
  role: 'auditor',
  tenant_id: T2,
  site_id: null,
  permissions: ['audit.read'],
}

describe('platform grant', () => {
  it('covers every tenant, site and platform-level object', () => {
    const g = [platformAdmin]
    expect(can(g, 'tenant.create', 'platform')).toBe(true)
    expect(can(g, 'user.manage', { tenantId: null })).toBe(true)
    expect(can(g, 'user.manage', { tenantId: T2 })).toBe(true)
    expect(can(g, 'site.update', { tenantId: T2, siteId: S2 })).toBe(true)
    expect(isPlatformFor(g, 'audit.read')).toBe(true)
  })

  it('does not give permissions the role lacks', () => {
    expect(can([platformAdmin], 'settings.manage', 'platform')).toBe(false)
  })
})

describe('tenant-wide grant', () => {
  const g = [tenantAdmin]

  it('covers its tenant and every site in it', () => {
    expect(can(g, 'user.manage', { tenantId: T1 })).toBe(true)
    expect(can(g, 'site.update', { tenantId: T1, siteId: S1 })).toBe(true)
    expect(can(g, 'site.update', { tenantId: T1, siteId: S2 })).toBe(true)
  })

  it('never covers other tenants, platform objects or platform actions', () => {
    expect(can(g, 'user.manage', { tenantId: T2 })).toBe(false)
    expect(can(g, 'user.manage', { tenantId: null })).toBe(false)
    expect(can(g, 'site.create', 'platform')).toBe(false)
    expect(isPlatformFor(g, 'audit.read')).toBe(false)
  })
})

describe('site grant', () => {
  const g = [siteAdmin]

  it('covers its site and tenant-level objects of its tenant', () => {
    expect(can(g, 'site.update', { tenantId: T1, siteId: S1 })).toBe(true)
    expect(can(g, 'tenant.read', { tenantId: T1 })).toBe(true)
    expect(tenantIdsFor(g, 'tenant.read')).toEqual(new Set([T1]))
  })

  it('does not cover sibling sites or other tenants', () => {
    expect(can(g, 'site.update', { tenantId: T1, siteId: S2 })).toBe(false)
    expect(can(g, 'tenant.read', { tenantId: T2 })).toBe(false)
  })
})

describe('combined grants', () => {
  it('unions scopes per permission, never across permissions', () => {
    const g = [siteAdmin, tenantAuditor]
    expect(can(g, 'audit.read', { tenantId: T2 })).toBe(true)
    expect(can(g, 'audit.read', { tenantId: T1 })).toBe(false)
    expect(can(g, 'site.update', { tenantId: T2, siteId: 'x' })).toBe(false)
    expect(canAny(g, 'audit.read')).toBe(true)
    expect(canAny(g, 'user.read')).toBe(false)
  })

  it('denies everything without grants', () => {
    expect(canAny([], 'tenant.read')).toBe(false)
    expect(can([], 'tenant.read', { tenantId: T1 })).toBe(false)
  })
})

describe('canChangeCertificate (rule A)', () => {
  const writer = (tenant: string | null, site: string | null): ScopedGrant => ({
    role: 'operator',
    tenant_id: tenant,
    site_id: site,
    permissions: ['cert.read', 'cert.write'],
  })

  it('platform and tenant-wide grants change any certificate of their tenants', () => {
    expect(canChangeCertificate([writer(null, null)], 'cert.write', T2, [])).toBe(true)
    expect(canChangeCertificate([writer(T1, null)], 'cert.write', T1, [])).toBe(true)
    expect(canChangeCertificate([writer(T1, null)], 'cert.write', T1, [S1, S2])).toBe(true)
    expect(canChangeCertificate([writer(T1, null)], 'cert.write', T2, [])).toBe(false)
  })

  it('Site grants must cover every Site; shared certificates need tenant-wide scope', () => {
    const s1 = [writer(T1, S1)]
    expect(canChangeCertificate(s1, 'cert.write', T1, [S1])).toBe(true)
    expect(canChangeCertificate(s1, 'cert.write', T1, [S1, S2])).toBe(false)
    expect(canChangeCertificate(s1, 'cert.write', T1, [])).toBe(false)
    expect(canChangeCertificate([...s1, writer(T1, S2)], 'cert.write', T1, [S1, S2])).toBe(true)
    expect(canChangeCertificate(s1, 'cert.key_download', T1, [S1])).toBe(false)
  })
})
