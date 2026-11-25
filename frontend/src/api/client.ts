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

  constructor(status: number, code: string) {
    super(code)
    this.name = 'ApiError'
    this.status = status
    this.code = code
  }
}

type UnauthorizedHandler = () => void
let onUnauthorized: UnauthorizedHandler | null = null

/** Called on any 401 from an authenticated endpoint (session expired or revoked). */
export function setUnauthorizedHandler(handler: UnauthorizedHandler): void {
  onUnauthorized = handler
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

export interface RequestOptions {
  method?: string
  body?: unknown
  /** Do not trigger the global 401 handler (used by the login form itself). */
  skipAuthRedirect?: boolean
}

export async function api<T>(path: string, options: RequestOptions = {}): Promise<T> {
  const method = (options.method ?? 'GET').toUpperCase()
  const headers: Record<string, string> = { Accept: 'application/json' }
  if (options.body !== undefined) headers['Content-Type'] = 'application/json'
  if (!SAFE_METHODS.has(method)) {
    const csrf = readCookie(CSRF_COOKIE)
    if (csrf) headers[CSRF_HEADER] = csrf
  }

  const response = await fetch(path, {
    method,
    headers,
    credentials: 'same-origin',
    body: options.body === undefined ? undefined : JSON.stringify(options.body),
  })

  if (response.status === 204) return undefined as T
  const body: unknown = await response.json().catch(() => null)
  if (!response.ok) {
    if (response.status === 401 && !options.skipAuthRedirect) onUnauthorized?.()
    throw new ApiError(response.status, errorCode(response.status, body))
  }
  return body as T
}
