import { describe, expect, it } from 'vitest'
import { createMemoryHistory, createRouter, type RouteRecordRaw } from 'vue-router'

import { hasCycle, trailOf } from './breadcrumbs'

const Page = { render: () => null }

function records(routes: RouteRecordRaw[]) {
  return createRouter({ history: createMemoryHistory(), routes }).getRoutes()
}

describe('trailOf', () => {
  const routes = records([
    { path: '/tenants', name: 'tenants', component: Page, meta: { title: 'nav.tenants' } },
    {
      path: '/tenants/:id',
      name: 'tenant',
      component: Page,
      meta: { title: 'tenants.detail', parent: 'tenants' },
    },
    {
      path: '/tenants/:id/sites/:siteId',
      name: 'site',
      component: Page,
      meta: { title: 'sites.edit', parent: 'tenant' },
    },
  ])

  it('walks meta.parent up to the top level', () => {
    expect(trailOf(routes, 'site').map((r) => r.name)).toEqual(['tenants', 'tenant', 'site'])
    expect(trailOf(routes, 'tenants').map((r) => r.name)).toEqual(['tenants'])
  })

  it('is empty for an unknown route', () => {
    expect(trailOf(routes, 'nope')).toEqual([])
  })

  it('stops at a missing parent', () => {
    const orphan = records([
      { path: '/x', name: 'x', component: Page, meta: { title: 'x', parent: 'gone' } },
    ])
    expect(trailOf(orphan, 'x').map((r) => r.name)).toEqual(['x'])
  })
})

describe('hasCycle', () => {
  it('finds a loop through meta.parent', () => {
    const looped = records([
      { path: '/a', name: 'a', component: Page, meta: { parent: 'b' } },
      { path: '/b', name: 'b', component: Page, meta: { parent: 'a' } },
    ])
    expect(hasCycle(looped, 'a')).toBe(true)
    expect(trailOf(looped, 'a').map((r) => r.name)).toEqual(['b', 'a'])
  })

  it('is false for a proper hierarchy', () => {
    const fine = records([
      { path: '/a', name: 'a', component: Page },
      { path: '/a/b', name: 'b', component: Page, meta: { parent: 'a' } },
    ])
    expect(hasCycle(fine, 'b')).toBe(false)
  })
})
