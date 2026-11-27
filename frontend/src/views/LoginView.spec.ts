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

import type { LoginStatus, Me, Restriction } from '@/api/auth'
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
    preferences: { theme: 'system', table_density: 'compact', tables: {} },
    password_expires_at: null,
    password_expiry_reminder: false,
    totp_required: true,
  }
}

interface Scenario {
  /** Status of POST /api/auth/login. */
  login: LoginStatus
  /** /api/me once signed in. */
  me: Me
}

let calls: string[] = []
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
