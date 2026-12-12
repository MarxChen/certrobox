/**
 * Thin fetch wrapper for the CertRoboX API.
 *
 * - The session lives in an HttpOnly cookie; the CSRF token is read from the readable
 *   `crx_csrf` cookie and sent as `X-CSRF-Token` on every state-changing request.
 * - Errors are raised as ApiError with the backend's error code (e.g. `login_failed`).
 */

const CSRF_COOKIE = 'crx_csrf'
const CSRF_HEADER = 'X-CSRF-Token'
const SAFE_METHODS = new Set(['GET', 'HEAD', 'OPTIONS'])

export class ApiError extends Error {
  readonly status: number
  readonly code: string
  /** Codes listed with the error, e.g. broken password rules or looser policy fields. */
  readonly items: readonly string[]
  /** The structured error detail ({code, ...}), e.g. the findings of a rejected import. */
  readonly detail: Readonly<Record<string, unknown>> | null

  constructor(
    status: number,
    code: string,
    items: readonly string[] = [],
    detail: Readonly<Record<string, unknown>> | null = null,
  ) {
    super(code)
    this.name = 'ApiError'
    this.status = status
    this.code = code
    this.items = items
    this.detail = detail
  }
}

/**
 * `violations` (password rules), `fields` (policy floor) or `domains` (domains taken, public or
 * in use) from a structured error detail.
 */
function errorItems(body: unknown): string[] {
  if (!body || typeof body !== 'object' || !('detail' in body)) return []
  const detail = body.detail
  if (!detail || typeof detail !== 'object' || Array.isArray(detail)) return []
  for (const key of ['violations', 'fields', 'domains'] as const) {
    const value = (detail as Record<string, unknown>)[key]
    if (Array.isArray(value)) return value.filter((v): v is string => typeof v === 'string')
  }
  return []
}

/** The detail of a structured error (an object with a code), else null. */
function errorDetail(body: unknown): Record<string, unknown> | null {
  if (!body || typeof body !== 'object' || !('detail' in body)) return null
  const detail = body.detail
  if (!detail || typeof detail !== 'object' || Array.isArray(detail)) return null
  return detail as Record<string, unknown>
}

/** Receives the error code: `session_expired` (idle or absolute limit) or `not_authenticated`. */
type UnauthorizedHandler = (code: string) => void
let onUnauthorized: UnauthorizedHandler | null = null

/** Called on any 401 from an authenticated endpoint (session expired or revoked). */
export function setUnauthorizedHandler(handler: UnauthorizedHandler): void {
  onUnauthorized = handler
}

/** Sent on requests the UI makes by itself (polling); they do not extend the idle logout. */
export const BACKGROUND_HEADER = 'X-CRX-Background'

type ActivityHandler = () => void
let onActivity: ActivityHandler | null = null

/**
 * Called after every answered request that counts as activity for the server's idle logout
 * (anything but background requests and 401 answers), so the idle warning can restart.
 */
export function setActivityHandler(handler: ActivityHandler | null): void {
  onActivity = handler
}

function readCookie(name: string): string | null {
  const prefix = `${name}=`
  for (const part of document.cookie.split(';')) {
    const item = part.trim()
    if (item.startsWith(prefix)) return decodeURIComponent(item.slice(prefix.length))
  }
  return null
}

function errorCode(status: number, body: unknown): string {
  if (body && typeof body === 'object' && 'detail' in body) {
    const detail = body.detail
    if (typeof detail === 'string') return detail
    if (detail && typeof detail === 'object' && 'code' in detail) {
      const code = detail.code
      if (typeof code === 'string') return code
    }
    if (Array.isArray(detail)) return 'validation_error'
  }
  return `http_${status}`
}

export type QueryValue = string | number | boolean | null | undefined
export type Query = Record<string, QueryValue>

/** `?a=1&b=x` from the set values; null, undefined, '' and false are left out. */
export function buildQuery(query: Query | undefined): string {
  if (!query) return ''
  const params = new URLSearchParams()
  for (const [key, value] of Object.entries(query)) {
    if (value === null || value === undefined || value === '' || value === false) continue
    params.append(key, String(value))
  }
  const text = params.toString()
  return text ? `?${text}` : ''
}

export interface RequestOptions {
  method?: string
  body?: unknown
  query?: Query
  /** Do not trigger the global 401 handler (used by the login form itself). */
  skipAuthRedirect?: boolean
  /** Made by the page itself (polling), not by the user: does not extend the idle logout. */
  background?: boolean
}

async function send(path: string, options: RequestOptions, accept: string): Promise<Response> {
  const method = (options.method ?? 'GET').toUpperCase()
  const headers: Record<string, string> = { Accept: accept }
  if (options.body !== undefined) headers['Content-Type'] = 'application/json'
  if (!SAFE_METHODS.has(method)) {
    const csrf = readCookie(CSRF_COOKIE)
    if (csrf) headers[CSRF_HEADER] = csrf
  }
  if (options.background) headers[BACKGROUND_HEADER] = '1'
  const response = await fetch(path + buildQuery(options.query), {
    method,
    headers,
    credentials: 'same-origin',
    body: options.body === undefined ? undefined : JSON.stringify(options.body),
  })
  if (response.status !== 401 && !options.background) onActivity?.()
  return response
}

async function fail(response: Response, options: RequestOptions): Promise<never> {
  const body: unknown = await response.json().catch(() => null)
  const code = errorCode(response.status, body)
  if (response.status === 401 && !options.skipAuthRedirect) onUnauthorized?.(code)
  throw new ApiError(response.status, code, errorItems(body), errorDetail(body))
}

export async function api<T>(path: string, options: RequestOptions = {}): Promise<T> {
  const response = await send(path, options, 'application/json')
  if (!response.ok) return fail(response, options)
  if (response.status === 204) return undefined as T
  return (await response.json().catch(() => null)) as T
}

function filenameOf(response: Response, fallback: string): string {
  const header = response.headers.get('Content-Disposition') ?? ''
  const match = /filename="([^"]+)"/.exec(header)
  return match?.[1] ?? fallback
}

/** GET a file and hand it to the browser as a download; errors raise ApiError like `api`. */
export async function download(
  path: string,
  query?: Query,
  fallbackName = 'download',
): Promise<string> {
  return downloadWith(path, { query }, fallbackName)
}

/**
 * Like `download`, with any method and a JSON body (e.g. a private key download, whose reason
 * and PFX password must not go into the URL). Returns the saved file name.
 */
export async function downloadWith(
  path: string,
  options: RequestOptions,
  fallbackName = 'download',
): Promise<string> {
  const response = await send(path, options, '*/*')
  if (!response.ok) return fail(response, options)
  const name = filenameOf(response, fallbackName)
  const url = URL.createObjectURL(await response.blob())
  const link = document.createElement('a')
  link.href = url
  link.download = name
  document.body.appendChild(link)
  link.click()
  link.remove()
  // Revoking synchronously can cancel the download in some browsers.
  setTimeout(() => URL.revokeObjectURL(url), 10_000)
  return name
}
