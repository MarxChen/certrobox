/**
 * The login page takes a restricted session straight to its pending step (password change or
 * TOTP enrolment), with and without the TOTP second step, and an unrestricted one to the
 * redirect target. Runs the whole app (App shell, real routes and navigation guard) on a
 * memory history, with the API mocked at `fetch`.
 */

import { createPinia, setActivePinia } from 'pinia'
import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest'
import { createApp, nextTick, type App as VueApp } from 'vue'
import { createMemoryHistory, type Router } from 'vue-router'

import type { Discovered, LoginStatus, Me, Restriction } from '@/api/auth'
import App from '@/App.vue'
import { i18n } from '@/i18n'
import { createAppRouter } from '@/router'

function me(restriction: Restriction | null, totpEnabled = false): Me {
  return {
    id: 'u1',
    username: 'alice',
    display_name: null,
    email: null,
    tenant_id: 't1',
    totp_enabled: totpEnabled,
    must_change_password: restriction === 'password_change_required',
    can_edit_own_trusted_ips: false,
    roles: [],
    permissions: [],
    restriction,
    client_ip: null,
    preferences: { theme: 'system', table_density: 'compact', sidebar_collapsed: false, tables: {} },
    password_expires_at: null,
    password_expiry_reminder: false,
    totp_required: true,
    account_type: 'local',
    session_idle_minutes: 30,
    session_idle_source: 'platform',
    session_idle_platform_minutes: 30,
  }
}

interface Scenario {
  /** Status of POST /api/auth/login. */
  login: LoginStatus
  /** /api/me once signed in. */
  me: Me
  /** GET /api/auth/options (default: no external source). */
  ssoEnabled?: boolean
  /** POST /api/auth/discover: response body, or an HTTP status to fail with. */
  discover?: Discovered | number
  /** POST /api/auth/sso/complete: login status, or an HTTP status to fail with. */
  complete?: LoginStatus | number
}

const SSO: Discovered = {
  next: 'sso',
  idp_id: 'idp-1',
  idp_name: 'Acme SSO',
  idp_type: 'saml',
  idps: null,
}
const PASSWORD: Discovered = {
  next: 'password',
  idp_id: null,
  idp_name: null,
  idp_type: null,
  idps: null,
}
const CHOICE: Discovered = {
  next: 'sso_choice',
  idp_id: null,
  idp_name: null,
  idp_type: null,
  idps: [
    { idp_id: 'idp-saml', idp_name: 'Acme ADFS', idp_type: 'saml' },
    { idp_id: 'idp-oidc', idp_name: 'Acme Google', idp_type: 'oidc' },
  ],
}

let calls: string[] = []
let bodies: string[] = []
let errors: unknown[] = []
let mounted: VueApp[] = []

function json(status: number, body: unknown): Promise<Response> {
  return Promise.resolve(
    new Response(JSON.stringify(body), {
      status,
      headers: { 'Content-Type': 'application/json' },
    }),
  )
}

function mockApi(scenario: Scenario): void {
  let signedIn = false
  vi.stubGlobal(
    'fetch',
    vi.fn((input: string, init?: RequestInit) => {
      const method = (init?.method ?? 'GET').toUpperCase()
      const path = input.split('?')[0] ?? input
      calls.push(`${method} ${path}`)
      bodies.push(typeof init?.body === 'string' ? init.body : '')
      if (path === '/api/auth/options') return json(200, { sso_enabled: !!scenario.ssoEnabled })
      if (method === 'POST' && path === '/api/auth/discover') {
        const d = scenario.discover ?? PASSWORD
        return typeof d === 'number' ? json(d, { detail: 'rate_limited' }) : json(200, d)
      }
      if (method === 'POST' && path === '/api/auth/sso/complete') {
        const c = scenario.complete ?? 'ok'
        if (typeof c === 'number') return json(c, { detail: 'login_failed' })
        signedIn = c !== 'totp_required'
        return json(200, {
          status: c,
          challenge_token: c === 'totp_required' ? 'challenge' : null,
          redirect: '/forbidden',
        })
      }
      if (method === 'POST' && path === '/api/auth/login') {
        signedIn = scenario.login !== 'totp_required'
        return json(200, {
          status: scenario.login,
          challenge_token: scenario.login === 'totp_required' ? 'challenge' : null,
        })
      }
      if (method === 'POST' && path === '/api/auth/login/totp') {
        signedIn = true
        return json(200, { status: 'ok', challenge_token: null })
      }
      if (path === '/api/me') {
        return signedIn ? json(200, scenario.me) : json(401, { detail: 'not_authenticated' })
      }
      // Pages of a restricted session.
      if (method === 'POST' && path === '/api/me/totp/setup') {
        return json(200, { secret: 'JBSWY3DPEHPK3PXP', otpauth_uri: 'otpauth://totp/x' })
      }
      if (path === '/api/me/password-policy') return json(200, { applies: false })
      if (path === '/api/me/trusted-ips') {
        return json(200, { entries: [], max_entries: 10, can_edit: false, client_ip: null })
      }
      if (path === '/health') return json(200, { status: 'ok', version: '0.0.0' })
      // Anything else is not open to a restricted session.
      return json(403, { detail: { code: scenario.me.restriction ?? 'forbidden' } })
    }),
  )
}

async function settle(): Promise<void> {
  for (let i = 0; i < 15; i += 1) await new Promise((resolve) => setTimeout(resolve, 0))
  await nextTick()
}

async function mountAt(path: string): Promise<{ router: Router; el: HTMLElement }> {
  const pinia = createPinia()
  setActivePinia(pinia)
  const router = createAppRouter(createMemoryHistory())
  const app = createApp(App)
  app.config.errorHandler = (error) => {
    errors.push(error)
  }
  app.use(pinia).use(i18n).use(router)
  await router.push(path)
  await router.isReady()
  const el = document.createElement('div')
  document.body.appendChild(el)
  app.mount(el)
  mounted.push(app)
  await settle()
  return { router, el }
}

function setInput(el: HTMLElement, index: number, value: string): void {
  const input = el.querySelectorAll<HTMLInputElement>('input')[index]
  if (!input) throw new Error(`no input #${index}`)
  input.value = value
  input.dispatchEvent(new Event('input', { bubbles: true }))
}

async function submit(el: HTMLElement): Promise<void> {
  await nextTick()
  const form = el.querySelector('form')
  if (!form) throw new Error('no form')
  form.dispatchEvent(new Event('submit', { bubbles: true, cancelable: true }))
  await settle()
}

async function signIn(el: HTMLElement): Promise<void> {
  setInput(el, 0, 'alice')
  setInput(el, 1, 'correct horse battery')
  await submit(el)
}

function alertText(el: HTMLElement): string {
  return el.querySelector('.n-alert')?.textContent ?? ''
}

beforeEach(() => {
  calls = []
  bodies = []
  errors = []
  mounted = []
  window.localStorage.clear()
  vi.spyOn(window, 'matchMedia').mockReturnValue({
    matches: false,
    addEventListener: () => undefined,
    removeEventListener: () => undefined,
  } as unknown as MediaQueryList)
})

afterEach(() => {
  for (const app of mounted) app.unmount()
  document.body.innerHTML = ''
  vi.unstubAllGlobals()
  vi.restoreAllMocks()
})

/** Lazy route chunks take a moment to compile in the test runner: wait for the route. */
async function expectRoute(router: Router, name: string): Promise<void> {
  await vi.waitFor(() => expect(router.currentRoute.value.name).toBe(name), {
    timeout: 5000,
    interval: 20,
  })
  await settle()
}

describe('login page', () => {
  it.each<[string, Scenario, string]>([
    [
      'TOTP required by the password rule (status totp_enrollment_required)',
      { login: 'totp_enrollment_required', me: me('totp_enrollment_required') },
      'totp-setup',
    ],
    [
      'TOTP enrolment pending although the login status says ok',
      { login: 'ok', me: me('totp_enrollment_required') },
      'totp-setup',
    ],
    [
      'password change pending (TOTP also required, but comes second)',
      { login: 'ok', me: me('password_change_required') },
      'account',
    ],
    ['no pending step: the redirect target', { login: 'ok', me: me(null) }, 'forbidden'],
  ])('%s', async (_name, scenario, expected) => {
    mockApi(scenario)
    const { router, el } = await mountAt('/login?redirect=/forbidden')
    await signIn(el)
    await expectRoute(router, expected)
    expect(errors).toEqual([])
    expect(alertText(el)).not.toContain('操作失敗')
  })

  it.each<[string, Me, string]>([
    ['a pending password change', me('password_change_required', true), 'account'],
    ['no pending step', me(null, true), 'home'],
  ])('after the TOTP second step, %s', async (_name, signedIn, expected) => {
    mockApi({ login: 'totp_required', me: signedIn })
    const { router, el } = await mountAt('/login')
    await signIn(el)
    expect(router.currentRoute.value.name).toBe('login')
    setInput(el, 0, '123456')
    await submit(el)
    expect(calls).toContain('POST /api/auth/login/totp')
    await expectRoute(router, expected)
    expect(errors).toEqual([])
  })

  it('loads the page in full when its code cannot be loaded (e.g. after a deployment)', async () => {
    mockApi({ login: 'totp_enrollment_required', me: me('totp_enrollment_required') })
    const { router, el } = await mountAt('/login')
    const assign = vi.fn()
    vi.stubGlobal('location', { ...window.location, assign })
    vi.spyOn(router, 'replace').mockRejectedValueOnce(
      new TypeError('Failed to fetch dynamically imported module: /assets/TotpSetupView-old.js'),
    )
    await signIn(el)
    expect(assign).toHaveBeenCalledWith('/account/totp')
    expect(alertText(el)).not.toContain('操作失敗')
  })

  it('shows the HTTP status and code of an error it has no text for', async () => {
    mockApi({ login: 'ok', me: me(null) })
    vi.stubGlobal(
      'fetch',
      vi.fn((input: string) =>
        input === '/api/auth/login'
          ? json(403, { detail: { code: 'some_new_code' } })
          : json(401, { detail: 'not_authenticated' }),
      ),
    )
    const { el } = await mountAt('/login')
    await signIn(el)
    expect(alertText(el)).toContain('操作失敗（403 some_new_code）')
  })
})

function testId(el: HTMLElement, id: string): HTMLElement | null {
  return el.querySelector<HTMLElement>(`[data-testid="${id}"]`)
}

describe('external sign-in', () => {
  it('keeps the single step while no external source is enabled', async () => {
    mockApi({ login: 'ok', me: me(null) })
    const { el } = await mountAt('/login')
    expect(calls).toContain('GET /api/auth/options')
    expect(testId(el, 'login-single')).not.toBeNull()
    expect(testId(el, 'login-identify')).toBeNull()
    expect(el.querySelectorAll('input')).toHaveLength(2)
  })

  it('asks for the identifier first, then the password for local accounts', async () => {
    mockApi({ login: 'ok', me: me(null), ssoEnabled: true, discover: PASSWORD })
    const { router, el } = await mountAt('/login')
    expect(testId(el, 'login-identify')).not.toBeNull()
    expect(el.querySelectorAll('input')).toHaveLength(1)
    setInput(el, 0, 'alice')
    await submit(el)
    expect(calls).toContain('POST /api/auth/discover')
    expect(testId(el, 'login-password')).not.toBeNull()
    expect(el.textContent).toContain('alice')
    setInput(el, 0, 'correct horse battery')
    await submit(el)
    const login = bodies[calls.indexOf('POST /api/auth/login')] ?? ''
    expect(JSON.parse(login)).toEqual({ username: 'alice', password: 'correct horse battery' })
    await expectRoute(router, 'home')
    expect(errors).toEqual([])
  })

  it('sends external accounts to their source, with a way back to the password', async () => {
    mockApi({ login: 'ok', me: me(null), ssoEnabled: true, discover: SSO })
    const { el } = await mountAt('/login?redirect=/admin/users')
    setInput(el, 0, 'bob@acme.test')
    await submit(el)
    expect(testId(el, 'login-sso-choice')?.textContent).toContain('Acme SSO')
    // One primary button; "use a password" and "change account" are outlined secondary
    // buttons side by side in one row below it.
    const step = testId(el, 'login-sso-choice')
    const primary = step?.querySelectorAll('button.n-button--primary-type:not(.n-button--ghost)')
    expect(primary).toHaveLength(1)
    expect(primary?.[0]?.getAttribute('data-testid')).toBe('sso-continue')
    const row = step?.querySelector('.login-secondary')
    const secondary = [...(row?.querySelectorAll('button') ?? [])]
    expect(secondary.map((b) => b.getAttribute('data-testid'))).toEqual([
      'use-password',
      'change-account',
    ])
    for (const b of secondary) {
      expect(b.classList.contains('crx-action-button')).toBe(true)
      expect(b.classList.contains('n-button--ghost')).toBe(true)
    }
    const assign = vi.fn()
    vi.stubGlobal('location', { ...window.location, assign })
    testId(el, 'sso-continue')?.click()
    expect(assign).toHaveBeenCalledWith(
      '/api/auth/sso/idp-1/start?login_hint=bob%40acme.test&redirect=%2Fadmin%2Fusers',
    )
    // Emergency local sign-in is always offered.
    testId(el, 'use-password')?.click()
    await settle()
    expect(testId(el, 'login-password')).not.toBeNull()
  })

  it('lets the user pick among the sources of their own customer', async () => {
    mockApi({ login: 'ok', me: me(null), ssoEnabled: true, discover: CHOICE })
    const { el } = await mountAt('/login')
    setInput(el, 0, 'amy@gmail.com')
    await submit(el)
    const step = testId(el, 'login-sso-choice')
    const radios = [...(step?.querySelectorAll<HTMLInputElement>('input[type="radio"]') ?? [])]
    expect(radios.map((r) => r.value)).toEqual(['idp-saml', 'idp-oidc'])
    expect(step?.textContent).toContain('Acme ADFS')
    expect(step?.textContent).toContain('Acme Google')
    // The first is preselected; picking the other one goes there.
    expect(radios[0]?.checked).toBe(true)
    radios[1]?.click()
    await settle()
    const assign = vi.fn()
    vi.stubGlobal('location', { ...window.location, assign })
    testId(el, 'sso-continue')?.click()
    expect(assign).toHaveBeenCalledWith('/api/auth/sso/idp-oidc/start?login_hint=amy%40gmail.com')
    // Same secondary buttons as with one source.
    expect(step?.querySelectorAll('.login-secondary button.crx-action-button')).toHaveLength(2)
    expect(errors).toEqual([])
  })

  it('says so when there were too many lookups', async () => {
    mockApi({ login: 'ok', me: me(null), ssoEnabled: true, discover: 429 })
    const { el } = await mountAt('/login')
    setInput(el, 0, 'alice')
    await submit(el)
    expect(alertText(el)).toContain('嘗試次數過多')
  })

  it.each([
    ['sso_idp_timeout', '外部身分來源回應逾時'],
    ['sso_idp_unreachable', '無法連線到外部身分來源'],
    ['saml_invalid_signature', '登入失敗'],
    ['login_failed', '登入失敗'],
  ])('shows the outcome of a failed external sign-in (%s)', async (code, text) => {
    mockApi({ login: 'ok', me: me(null), ssoEnabled: true })
    const { el } = await mountAt(`/login?sso_error=${code}`)
    expect(alertText(el)).toContain(text)
    expect(alertText(el)).not.toContain('saml')
  })

  it('completes the sign-in with the ticket, then the TOTP step', async () => {
    mockApi({ login: 'ok', me: me(null, true), ssoEnabled: true, complete: 'totp_required' })
    const { router, el } = await mountAt('/login/sso#ticket=t-123')
    expect(calls).toContain('POST /api/auth/sso/complete')
    expect(JSON.parse(bodies[calls.indexOf('POST /api/auth/sso/complete')] ?? '')).toEqual({
      ticket: 't-123',
    })
    // The single-use ticket is dropped from the address.
    expect(router.currentRoute.value.hash).toBe('')
    expect(testId(el, 'login-totp')).not.toBeNull()
    setInput(el, 0, '123456')
    await submit(el)
    // Back to where the sign-in started (the redirect kept by the server).
    await expectRoute(router, 'forbidden')
    expect(errors).toEqual([])
  })

  it('falls back to the first step when the ticket is refused', async () => {
    mockApi({ login: 'ok', me: me(null), ssoEnabled: true, complete: 401 })
    const { el } = await mountAt('/login/sso#ticket=used')
    expect(alertText(el)).toContain('登入失敗')
    expect(testId(el, 'login-identify')).not.toBeNull()
  })
})
