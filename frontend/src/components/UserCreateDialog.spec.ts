/**
 * Copying a user: the dialog pre-fills the customer, roles and password rule from the source,
 * offers its trusted IPs, and sends only what the admin re-entered plus `copied_from` (never
 * TOTP, sign-in history or lockout state).
 */

import { NConfigProvider, NDialogProvider, NMessageProvider } from 'naive-ui'
import { createPinia, setActivePinia } from 'pinia'
import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest'
import { createApp, h, nextTick, ref, type App as VueApp } from 'vue'
import { createMemoryHistory, createRouter } from 'vue-router'

import type { Me } from '@/api/auth'
import type { User } from '@/api/users'
import { i18n } from '@/i18n'
import { useAuthStore } from '@/stores/auth'

import UserCreateDialog from './UserCreateDialog.vue'

const NOW = '2026-11-27T00:00:00+00:00'
const SOURCE: User = {
  id: 'u2',
  tenant_id: 't1',
  account_type: 'local',
  username: 'template',
  email: 'template@example.com',
  display_name: 'Template',
  is_active: true,
  totp_enabled: true,
  must_change_password: false,
  can_edit_own_trusted_ips: true,
  locked_until: '2099-01-01T00:00:00+00:00',
  last_login_at: NOW,
  password_policy_id: 'p2',
  password_changed_at: NOW,
  created_at: NOW,
}
const RULES = {
  min_length: 12,
  min_upper: 0,
  min_lower: 0,
  min_digit: 0,
  min_symbol: 0,
  max_age_days: 0,
  expiry_reminder_days: 0,
  history_count: 0,
  lockout_max_failures: 5,
  lockout_minutes: 15,
  check_common_passwords: true,
  check_username: true,
  require_totp: false,
}
const policy = (id: string, tenant: string | null, name: string, isDefault: boolean) => ({
  ...RULES,
  id,
  tenant_id: tenant,
  name,
  description: null,
  is_default: isDefault,
  created_at: NOW,
  updated_at: NOW,
  user_count: 0,
  looser_than_system_default: [],
})

function tenantAdmin(): Me {
  const permissions = ['tenant.read', 'site.read', 'user.read', 'user.manage', 'trusted_ip.manage', 'password_policy.manage'] as const
  return {
    id: 'u1',
    username: 'acme-admin',
    display_name: null,
    email: null,
    tenant_id: 't1',
    totp_enabled: false,
    must_change_password: false,
    can_edit_own_trusted_ips: false,
    roles: [{ role: 'tenant_admin', tenant_id: 't1', site_id: null, permissions: [...permissions] }],
    permissions: [...permissions],
    restriction: null,
    client_ip: null,
    preferences: { theme: 'system', table_density: 'compact', sidebar_collapsed: false, tables: {} },
    password_expires_at: null,
    password_expiry_reminder: false,
    totp_required: false,
    account_type: 'local',
    session_idle_minutes: 30,
    session_idle_source: 'platform',
    session_idle_platform_minutes: 30,
  }
}

let posted: unknown[] = []
let mounted: VueApp[] = []

function mockApi(): void {
  const table: [string, RegExp, unknown][] = [
    ['GET', /^\/api\/tenants$/, [{ id: 't1', name: 'Acme', contact: null, expiry_threshold_days: 30, created_at: NOW }]],
    ['GET', /^\/api\/sites$/, [{ id: 's1', tenant_id: 't1', name: 'DC1', kind: 'datacenter', description: null, created_at: NOW }]],
    [
      'GET',
      /^\/api\/password-policies$/,
      [policy('p1', null, 'predefined-pwd-rule', true), policy('p2', 't1', 'Acme strict', false)],
    ],
    [
      'GET',
      /^\/api\/users\/u2\/roles$/,
      [
        { id: 'r1', role: 'operator', tenant_id: 't1', site_id: 's1', created_at: NOW },
        { id: 'r2', role: 'readonly', tenant_id: 't1', site_id: null, created_at: NOW },
      ],
    ],
    [
      'GET',
      /^\/api\/users\/u2\/trusted-ips$/,
      {
        entries: [
          { id: 'i1', network: '198.51.100.0/24', note: null, created_at: NOW },
          { id: 'i2', network: '203.0.113.7/32', note: null, created_at: NOW },
        ],
        max_entries: 10,
        can_edit: true,
        client_ip: null,
      },
    ],
  ]
  vi.stubGlobal(
    'fetch',
    vi.fn((input: string, init?: RequestInit) => {
      const method = (init?.method ?? 'GET').toUpperCase()
      const path = input.split('?')[0] ?? input
      if (method === 'POST' && path === '/api/users') {
        posted.push(JSON.parse(typeof init?.body === 'string' ? init.body : 'null'))
        return Promise.resolve(
          new Response(
            JSON.stringify({ ...SOURCE, id: 'u3', username: 'copy', generated_password: 'Gen-Pass-Once-123456' }),
            { status: 201, headers: { 'Content-Type': 'application/json' } },
          ),
        )
      }
      const hit = table.find(([m, pattern]) => m === method && pattern.test(path))
      return Promise.resolve(
        new Response(JSON.stringify(hit ? hit[2] : { detail: 'not_found' }), {
          status: hit ? 200 : 404,
          headers: { 'Content-Type': 'application/json' },
        }),
      )
    }),
  )
}

async function settle(): Promise<void> {
  for (let i = 0; i < 10; i += 1) await new Promise((resolve) => setTimeout(resolve, 0))
  await nextTick()
}

function mountDialog(): HTMLElement {
  const pinia = createPinia()
  setActivePinia(pinia)
  useAuthStore().me = tenantAdmin()
  const router = createRouter({
    history: createMemoryHistory(),
    routes: [
      { path: '/', component: { render: () => null } },
      { path: '/users/:id', name: 'user-detail', component: { render: () => null } },
    ],
  })
  const show = ref(true)
  const app = createApp({
    render: () =>
      h(NConfigProvider, null, () =>
        h(NMessageProvider, null, () =>
          h(NDialogProvider, null, () =>
            h(UserCreateDialog, {
              show: show.value,
              'onUpdate:show': (v: boolean) => (show.value = v),
              source: SOURCE,
            }),
          ),
        ),
      ),
  })
  app.config.errorHandler = (error) => {
    throw error
  }
  app.use(pinia).use(i18n).use(router)
  const el = document.createElement('div')
  document.body.appendChild(el)
  app.mount(el)
  mounted.push(app)
  return el
}

beforeEach(() => {
  posted = []
  mounted = []
})

afterEach(() => {
  for (const app of mounted) app.unmount()
  document.body.innerHTML = ''
  vi.unstubAllGlobals()
})

describe('UserCreateDialog (copy)', () => {
  it('pre-fills the source and sends only what may be copied', async () => {
    mockApi()
    mountDialog()
    await settle()
    // The modal is teleported to the body.
    const body = document.body
    expect(body.textContent).toContain('複製使用者「template」')
    expect(body.textContent).toContain('操作員 · DC1')
    expect(body.textContent).toContain('唯讀 · 整個客戶')
    expect(body.textContent).toContain('Acme strict')
    expect(body.textContent).toContain('一併複製信任 IP（2 筆）')
    // Re-entered fields start empty.
    const inputs = [...body.querySelectorAll<HTMLInputElement>('input.n-input__input-el')]
    expect(inputs.slice(0, 3).map((i) => i.value)).toEqual(['', '', ''])

    const usernameInput = inputs[0]
    expect(usernameInput).toBeDefined()
    if (!usernameInput) return
    usernameInput.value = 'copy'
    usernameInput.dispatchEvent(new Event('input', { bubbles: true }))
    await settle()
    const submit = [...body.querySelectorAll<HTMLButtonElement>('button')].find(
      (b) => b.textContent?.trim() === '新增',
    )
    expect(submit).toBeDefined()
    submit?.click()
    await settle()

    expect(posted).toEqual([
      {
        username: 'copy',
        // The copy keeps the source's account type (local: with a password).
        account_type: 'local',
        password: null,
        generate_password: true,
        tenant_id: 't1',
        password_policy_id: 'p2',
        display_name: null,
        email: null,
        can_edit_own_trusted_ips: true,
        roles: [
          { role: 'operator', site_id: 's1' },
          { role: 'readonly', site_id: null },
        ],
        copied_from: 'u2',
        copy_trusted_ips: true,
      },
    ])
    // The generated password is shown once.
    expect(body.textContent).toContain('只會顯示這一次')
    expect(
      [...body.querySelectorAll<HTMLInputElement>('input')].some(
        (i) => i.value === 'Gen-Pass-Once-123456',
      ),
    ).toBe(true)
  })
})
