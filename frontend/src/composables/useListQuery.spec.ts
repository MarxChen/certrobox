import { describe, expect, it } from 'vitest'

import { readListQuery, writeListQuery } from './useListQuery'

const DEFAULTS = { q: '', tenant: null as string | null }

describe('readListQuery', () => {
  it('uses the defaults for an empty query', () => {
    expect(readListQuery({}, DEFAULTS)).toEqual({
      filters: { q: '', tenant: null },
      page: 1,
      pageSize: 20,
      sort: null,
    })
  })

  it('reads filters, page, page size and sort', () => {
    const state = readListQuery(
      { q: 'bob', tenant: 't1', page: '3', pageSize: '50', sort: '-name' },
      DEFAULTS,
    )
    expect(state).toEqual({
      filters: { q: 'bob', tenant: 't1' },
      page: 3,
      pageSize: 50,
      sort: '-name',
    })
  })

  it('ignores malformed values and keys the list does not own', () => {
    const state = readListQuery(
      { q: ['a', 'b'], page: '0', pageSize: 'x', other: 'y' },
      DEFAULTS,
    )
    expect(state).toEqual({ filters: { q: '', tenant: null }, page: 1, pageSize: 20, sort: null })
  })
})

describe('writeListQuery', () => {
  it('leaves defaults out and keeps other keys', () => {
    const query = writeListQuery({ tab: 'roles', q: 'old' }, DEFAULTS, {
      filters: { q: '', tenant: 't1' },
      page: 1,
      pageSize: 20,
      sort: null,
    })
    expect(query).toEqual({ tab: 'roles', tenant: 't1' })
  })

  it('writes the page and sort when set', () => {
    const query = writeListQuery({}, DEFAULTS, {
      filters: { q: 'bob', tenant: null },
      page: 2,
      pageSize: 50,
      sort: 'name',
    })
    expect(query).toEqual({ q: 'bob', page: '2', pageSize: '50', sort: 'name' })
  })

  it('round-trips through readListQuery', () => {
    const state = { filters: { q: 'x', tenant: 't2' }, page: 4, pageSize: 20, sort: null }
    const query = writeListQuery({}, DEFAULTS, state) as Record<string, string>
    expect(readListQuery(query, DEFAULTS)).toEqual(state)
  })
})
