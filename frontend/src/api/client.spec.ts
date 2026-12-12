import { afterEach, describe, expect, it, vi } from 'vitest'

import {
  ApiError,
  BACKGROUND_HEADER,
  api,
  buildQuery,
  download,
  downloadWith,
  setActivityHandler,
  setUnauthorizedHandler,
} from './client'

function respond(status: number, body: BodyInit | null, headers: Record<string, string> = {}) {
  return vi.fn().mockResolvedValue(new Response(body, { status, headers }))
}

afterEach(() => {
  vi.unstubAllGlobals()
  document.cookie = 'crx_csrf=; expires=Thu, 01 Jan 1970 00:00:00 GMT; path=/'
})

describe('buildQuery', () => {
  it('drops empty values and encodes the rest', () => {
    expect(buildQuery(undefined)).toBe('')
    expect(buildQuery({ a: null, b: undefined, c: '', d: false })).toBe('')
    expect(buildQuery({ q: 'a b&c', limit: 10, include: true })).toBe(
      '?q=a+b%26c&limit=10&include=true',
    )
    expect(buildQuery({ zero: 0 })).toBe('?zero=0')
  })
})

describe('api', () => {
  it('appends the query and sends CSRF only on state-changing requests', async () => {
    document.cookie = 'crx_csrf=tok123; path=/'
    const fetchMock = respond(200, '{"ok":true}', { 'Content-Type': 'application/json' })
    vi.stubGlobal('fetch', fetchMock)

    await api('/api/x', { query: { a: 1 } })
    await api('/api/x', { method: 'POST', body: {} })

    const [getUrl, getInit] = fetchMock.mock.calls[0] as [string, RequestInit]
    expect(getUrl).toBe('/api/x?a=1')
    expect(getInit.headers).not.toHaveProperty('X-CSRF-Token')
    const [, postInit] = fetchMock.mock.calls[1] as [string, RequestInit]
    expect(postInit.headers).toHaveProperty('X-CSRF-Token', 'tok123')
  })

  it('raises the backend error code', async () => {
    vi.stubGlobal('fetch', respond(409, '{"detail":"tenant_not_empty"}'))
    await expect(api('/api/x')).rejects.toMatchObject({ status: 409, code: 'tenant_not_empty' })
  })

  it('keeps the listed violations or fields of a structured error', async () => {
    vi.stubGlobal(
      'fetch',
      respond(
        422,
        '{"detail":{"code":"password_policy_violation","violations":["too_short","needs_digit"]}}',
      ),
    )
    await expect(api('/api/x')).rejects.toMatchObject({
      code: 'password_policy_violation',
      items: ['too_short', 'needs_digit'],
    })
    vi.stubGlobal(
      'fetch',
      respond(422, '{"detail":{"code":"policy_below_system_default","fields":["min_length"]}}'),
    )
    await expect(api('/api/x')).rejects.toMatchObject({ items: ['min_length'] })
    vi.stubGlobal('fetch', respond(409, '{"detail":"conflict"}'))
    await expect(api('/api/x')).rejects.toMatchObject({ items: [], detail: null })
  })

  it('keeps a structured detail for callers that read more than the code', async () => {
    const findings = [{ code: 'expired', severity: 'reject', fingerprint: null, detail: {} }]
    vi.stubGlobal(
      'fetch',
      respond(422, JSON.stringify({ detail: { code: 'certificate_rejected', findings } })),
    )
    await expect(api('/api/x')).rejects.toMatchObject({
      code: 'certificate_rejected',
      detail: { code: 'certificate_rejected', findings },
    })
  })
})

describe('download', () => {
  it('saves the body under the server-provided file name', async () => {
    vi.stubGlobal(
      'fetch',
      respond(200, 'id,ts\n', {
        'Content-Type': 'text/csv',
        'Content-Disposition': 'attachment; filename="crx-audit-20261126T010203Z.csv"',
      }),
    )
    const createObjectURL = vi.fn().mockReturnValue('blob:x')
    vi.stubGlobal('URL', Object.assign(URL, { createObjectURL, revokeObjectURL: vi.fn() }))
    const click = vi.spyOn(HTMLAnchorElement.prototype, 'click').mockImplementation(() => {})

    const name = await download('/api/audit-logs/export.csv', { action: 'a' }, 'fallback.csv')

    expect(name).toBe('crx-audit-20261126T010203Z.csv')
    expect(click).toHaveBeenCalledOnce()
    expect(createObjectURL).toHaveBeenCalledOnce()
  })

  it('raises ApiError and triggers the 401 handler like api()', async () => {
    const onUnauthorized = vi.fn()
    setUnauthorizedHandler(onUnauthorized)
    vi.stubGlobal('fetch', respond(422, '{"detail":"export_too_large"}'))
    await expect(download('/x')).rejects.toEqual(new ApiError(422, 'export_too_large'))
    expect(onUnauthorized).not.toHaveBeenCalled()

    vi.stubGlobal('fetch', respond(401, '{"detail":"not_authenticated"}'))
    await expect(download('/x')).rejects.toBeInstanceOf(ApiError)
    expect(onUnauthorized).toHaveBeenCalledOnce()
  })

  it('posts a JSON body with CSRF and keeps it out of the URL', async () => {
    document.cookie = 'crx_csrf=tok123; path=/'
    const fetchMock = respond(200, 'PEM', {
      'Content-Disposition': 'attachment; filename="web-v1.key.pem"',
    })
    vi.stubGlobal('fetch', fetchMock)
    vi.stubGlobal('URL', Object.assign(URL, { createObjectURL: vi.fn(), revokeObjectURL: vi.fn() }))
    vi.spyOn(HTMLAnchorElement.prototype, 'click').mockImplementation(() => {})

    const body = { format: 'pfx', reason: 'renew', pfx_password: 'p'.repeat(12) }
    const name = await downloadWith('/api/k', { method: 'POST', body }, 'fallback')

    expect(name).toBe('web-v1.key.pem')
    const [url, init] = fetchMock.mock.calls[0] as [string, RequestInit]
    expect(url).toBe('/api/k')
    expect(init.method).toBe('POST')
    expect(init.body).toBe(JSON.stringify(body))
    expect((init.headers as Record<string, string>)['X-CSRF-Token']).toBe('tok123')
  })
})

describe('idle logout support', () => {
  afterEach(() => setActivityHandler(null))

  it('marks background requests and reports only real activity', async () => {
    const onActivity = vi.fn()
    setActivityHandler(onActivity)
    const fetchMock = vi.fn(() => Promise.resolve(new Response('{}', { status: 200 })))
    vi.stubGlobal('fetch', fetchMock)

    await api('/api/push-jobs/1', { background: true })
    const [, polled] = fetchMock.mock.calls[0] as unknown as [string, RequestInit]
    expect((polled.headers as Record<string, string>)[BACKGROUND_HEADER]).toBe('1')
    expect(onActivity).not.toHaveBeenCalled()

    await api('/api/push-jobs/1')
    const [, clicked] = fetchMock.mock.calls[1] as unknown as [string, RequestInit]
    expect((clicked.headers as Record<string, string>)[BACKGROUND_HEADER]).toBeUndefined()
    expect(onActivity).toHaveBeenCalledOnce()

    // A refused request (other than 401) still reached the server as the user's request.
    vi.stubGlobal('fetch', respond(403, '{"detail":"forbidden"}'))
    await expect(api('/api/x')).rejects.toBeInstanceOf(ApiError)
    expect(onActivity).toHaveBeenCalledTimes(2)
  })

  it('does not report a 401 as activity and passes its code to the 401 handler', async () => {
    const onActivity = vi.fn()
    const onUnauthorized = vi.fn()
    setActivityHandler(onActivity)
    setUnauthorizedHandler(onUnauthorized)
    vi.stubGlobal('fetch', respond(401, '{"detail":"session_expired"}'))

    await expect(api('/api/x')).rejects.toEqual(new ApiError(401, 'session_expired'))
    expect(onUnauthorized).toHaveBeenCalledWith('session_expired')
    expect(onActivity).not.toHaveBeenCalled()
  })
})
