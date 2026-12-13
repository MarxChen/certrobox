import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest'

import type { SearchResult } from '@/api/search'

import { isTypingTarget, searchable, searchEntries, useGlobalSearch } from './globalSearch'

function result(q: string, overrides: Partial<SearchResult> = {}): SearchResult {
  return {
    q,
    limit: 5,
    certificates: {
      items: [
        {
          id: 'c1',
          name: 'www',
          tenant_id: 't1',
          tenant_name: 'Acme',
          subject_dn: 'CN=www',
          expiry_status: 'urgent',
          days_remaining: 3,
        },
      ],
      total: 9,
    },
    targets: { items: [], total: 0 },
    organizations: {
      items: [
        { kind: 'tenant', id: 't1', name: 'Acme', tenant_id: 't1', tenant_name: null },
        { kind: 'site', id: 's1', name: 'DC1', tenant_id: 't1', tenant_name: 'Acme' },
      ],
      total: 2,
    },
    ...overrides,
  }
}

describe('searchEntries', () => {
  it('lists each non-empty group followed by its "view all" row with the same words', () => {
    const entries = searchEntries(result('ac'))
    expect(entries.map((e) => [e.key, e.title, e.total])).toEqual([
      ['certificates:c1', 'www', undefined],
      ['certificates:all', null, 9],
      ['organizations:tenant:t1', 'Acme', undefined],
      ['organizations:site:s1', 'DC1', undefined],
      ['organizations:all', null, 2],
    ])
    expect(entries[0]?.to).toEqual({ name: 'certificate-detail', params: { id: 'c1' } })
    expect(entries[0]?.status).toBe('urgent')
    expect(entries[1]?.to).toEqual({ name: 'certificates', query: { q: 'ac' } })
    // A Site opens its tenant.
    expect(entries[3]?.to).toEqual({ name: 'tenant-detail', params: { id: 't1' } })
    expect(entries[3]?.subtitle).toBe('Acme')
    expect(entries[4]?.to).toEqual({ name: 'tenants', query: { q: 'ac' } })
  })

  it('has no tenant group for tenant accounts', () => {
    const entries = searchEntries(result('ww', { organizations: null }))
    expect(entries.map((e) => e.group)).toEqual(['certificates', 'certificates'])
  })
})

describe('searchable / isTypingTarget', () => {
  it('needs two characters after trimming', () => {
    expect(searchable(' a ')).toBeNull()
    expect(searchable('  ab ')).toBe('ab')
  })

  it('recognises inputs, text areas, selects and editable elements', () => {
    expect(isTypingTarget(document.createElement('input'))).toBe(true)
    expect(isTypingTarget(document.createElement('textarea'))).toBe(true)
    const div = document.createElement('div')
    expect(isTypingTarget(div)).toBe(false)
    div.contentEditable = 'true'
    expect(isTypingTarget(div)).toBe(true)
    expect(isTypingTarget(null)).toBe(false)
  })
})

describe('useGlobalSearch', () => {
  beforeEach(() => {
    vi.useFakeTimers()
  })
  afterEach(() => {
    vi.useRealTimers()
  })

  it('waits for the pause in typing and sends only the last words', async () => {
    const fetch = vi.fn((q: string) => Promise.resolve(result(q)))
    const search = useGlobalSearch(fetch, 250)
    search.input('w')
    search.input('ww')
    search.input('www')
    expect(search.loading.value).toBe(true)
    await vi.advanceTimersByTimeAsync(249)
    expect(fetch).not.toHaveBeenCalled()
    await vi.advanceTimersByTimeAsync(1)
    expect(fetch).toHaveBeenCalledTimes(1)
    expect(fetch).toHaveBeenCalledWith('www')
    expect(search.result.value?.q).toBe('www')
    expect(search.loading.value).toBe(false)
  })

  it('ignores an older answer that arrives after a newer request', async () => {
    let release: (value: SearchResult) => void = () => undefined
    const fetch = vi
      .fn<(q: string) => Promise<SearchResult>>()
      .mockImplementationOnce((q) => new Promise((resolve) => (release = () => resolve(result(q)))))
      .mockImplementation((q) => Promise.resolve(result(q)))
    const search = useGlobalSearch(fetch, 10)
    search.input('old')
    await vi.advanceTimersByTimeAsync(10)
    search.input('new')
    await vi.advanceTimersByTimeAsync(10)
    expect(search.result.value?.q).toBe('new')
    release(result('old'))
    await vi.advanceTimersByTimeAsync(0)
    expect(search.result.value?.q).toBe('new')
  })

  it('clears the results below two characters, and reports a failure', async () => {
    const fetch = vi.fn(() => Promise.reject(new Error('down')))
    const search = useGlobalSearch(fetch, 10)
    search.input('ab')
    await vi.advanceTimersByTimeAsync(10)
    expect(search.failed.value).toBe(true)
    expect(search.result.value).toBeNull()
    search.input('a')
    expect(search.failed.value).toBe(false)
    expect(search.loading.value).toBe(false)
    await vi.advanceTimersByTimeAsync(100)
    expect(fetch).toHaveBeenCalledTimes(1)
  })

  it('moves through the rows with wrap-around', async () => {
    const search = useGlobalSearch((q) => Promise.resolve(result(q)), 10)
    search.input('ac')
    await vi.advanceTimersByTimeAsync(10)
    expect(search.current()).toBeNull()
    search.move(1)
    expect(search.current()?.key).toBe('certificates:c1')
    search.move(-1)
    expect(search.current()?.key).toBe('organizations:all')
    search.move(1)
    expect(search.current()?.key).toBe('certificates:c1')
    search.clear()
    expect(search.entries.value).toEqual([])
    expect(search.active.value).toBe(-1)
  })
})
