/**
 * M5 WP-4j: adding a FortiADC binding by virtual server. The selects of naive-ui are replaced by
 * plain ones, so the tests pick what a person picks and read what the form then shows and sends.
 */

import { createPinia } from 'pinia'
import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest'
import { createApp, h, nextTick, ref, type App as VueApp, type FunctionalComponent } from 'vue'

import type { Binding, DeviceKind, Target, TargetInventory } from '@/api/targets'
import { i18n } from '@/i18n'

vi.mock('naive-ui', async (original) => {
  const { h } = await import('vue')
  type Option = { label: string; value: string; disabled?: boolean }
  const NSelect: FunctionalComponent<
    { value?: string | null; options?: Option[] },
    { 'update:value': (value: string) => void }
  > = (props, { emit }) =>
    h(
      'select',
      {
        'data-value': props.value,
        onChange: (e: Event) => emit('update:value', (e.target as HTMLSelectElement).value),
      },
      (props.options ?? []).map((o) =>
        h('option', { value: o.value, disabled: o.disabled }, o.label),
      ),
    )
  NSelect.props = ['value', 'options']
  NSelect.emits = ['update:value']
  // Shown in place, not teleported.
  const NModal: FunctionalComponent<{ show?: boolean }> = (props, { slots }) =>
    props.show ? h('div', [slots.default?.(), slots.footer?.(), slots.action?.()]) : null
  NModal.props = ['show']
  NModal.inheritAttrs = false
  return { ...(await original<typeof import('naive-ui')>()), NSelect, NModal }
})

const { createBinding, updateBinding, inventory } = vi.hoisted(() => ({
  createBinding: vi.fn(),
  updateBinding: vi.fn(),
  inventory: vi.fn(),
}))
vi.mock('@/api/targets', () => ({
  targetsApi: { createBinding, updateBinding, inventory, readInventory: inventory },
}))
vi.mock('@/api/certificates', () => ({
  certificatesApi: {
    list: () =>
      Promise.resolve({
        items: [
          { id: 'c-www', name: 'www.example.com', site_ids: [] },
          {
            id: 'c-other',
            name: 'other.example.com',
            site_ids: [],
            current_version: {
              subject_dn: 'CN=other.example.com',
              san: [{ type: 'dns', value: 'other.example.com' }],
            },
          },
          {
            id: 'c-wild',
            name: 'wildcard',
            site_ids: [],
            current_version: {
              subject_dn: 'O=Example',
              san: [{ type: 'dns', value: '*.example.org' }],
            },
          },
        ],
      }),
  },
}))

const { default: BindingDialog } = await import('./BindingDialog.vue')

const TARGET = {
  id: 't1',
  name: 'FADC-804',
  tenant_id: 'o1',
  site_id: 's1',
  kind: 'fortiadc',
  host: '10.16.0.164',
  port: 443,
  credential_set: true,
  params: {},
} as unknown as Target
const KIND = {
  kind: 'fortiadc',
  inventory: true,
  services: ['cert_group'],
  checks_per_server: ['cert_group'],
  adds_entry: { cert_group: 'member' },
  scopes: {
    cert_group: {
      type: 'object',
      additionalProperties: false,
      properties: {
        group: { type: 'string', title: 'Group' },
        member: { type: 'integer', title: 'Member' },
        vdom: { type: 'string', title: 'VDOM', default: 'root' },
      },
      required: ['group', 'member'],
    },
  },
} as unknown as DeviceKind
/** As on the lab unit: one global group behind a virtual server of each VDOM. */
const SHARED = { group: 'sites', member: 1, vdom: 'global' }
const OWN = { group: 'vd1-own', member: 1, vdom: 'vd1' }
const READ = {
  read_at: new Date().toISOString(),
  inventory: {
    truncated: false,
    scopes: {
      cert_group: [
        {
          scope: SHARED,
          details: {
            certificate: 'www-20270202',
            profile: 'root: p1, vd1: p2',
            server_profiles: 'p1;p2',
            addresses: '10.16.0.64:443;172.16.0.164:443',
          },
          used_by: ['root: www-vs', 'vd1: www-vs'],
          unsupported: null,
        },
        {
          scope: OWN,
          details: { certificate: 'by-hand', profile: 'p3', addresses: '172.16.0.165:443' },
          used_by: ['vd1: api-vs'],
          unsupported: null,
        },
      ],
    },
  },
  certificates: [
    {
      object_name: 'www-20270202',
      certificate_id: 'c-www',
      certificate_name: 'www.example.com',
      version_no: 3,
    },
  ],
} as unknown as TargetInventory
const BOUND = {
  id: 'b1',
  service: 'cert_group',
  scope: SHARED,
  certificate_id: 'c-www',
  certificate_name: 'www.example.com',
  confirm: null,
  checks: [
    { server: 'root: www-vs', confirm: 'www.example.com@10.16.0.64:443' },
    { server: 'vd1: www-vs', confirm: null },
  ],
} as unknown as Binding

let app: VueApp | null = null
let el: HTMLElement

async function settle(): Promise<void> {
  for (let i = 0; i < 8; i++) {
    await Promise.resolve()
    await nextTick()
  }
}

async function open(
  bindings: Binding[],
  binding: Binding | null = null,
  rowServer: string | null = null,
): Promise<void> {
  const show = ref(false)
  el = document.createElement('div')
  document.body.append(el)
  app = createApp({
    render: () =>
      h(BindingDialog, {
        show: show.value,
        'onUpdate:show': (value: boolean) => (show.value = value),
        target: TARGET,
        kind: KIND,
        binding,
        taken: bindings.map((b) => b.service),
        bindings,
        rowServer,
      }),
  })
  app.use(createPinia()).use(i18n).mount(el)
  show.value = true
  await settle()
}

const selects = () => [...el.querySelectorAll('select')]
const optionsOf = (at: number) => [...(selects()[at]?.options ?? [])].map((o) => o.textContent)
/** The certificate select is the last one. */
const certificate = () => selects().at(-1)?.dataset.value ?? null
/** SSL Check address by virtual server. */
const address = () =>
  Object.fromEntries(
    [...el.querySelectorAll<HTMLInputElement>('input[aria-label]')].map((i) => [
      i.getAttribute('aria-label'),
      i.value,
    ]),
  )
async function type(server: string, value: string): Promise<void> {
  const input = el.querySelector<HTMLInputElement>(`input[aria-label="${server}"]`)
  if (!input) throw new Error(`no address for ${server}`)
  input.value = value
  input.dispatchEvent(new Event('input'))
  await settle()
}
const text = () => el.textContent ?? ''

async function pick(at: number, value: string): Promise<void> {
  const select = selects()[at]
  if (!select) throw new Error(`no select ${at}`)
  select.value = value
  select.dispatchEvent(new Event('change'))
  await settle()
}
async function press(label: string): Promise<void> {
  const button = [...el.querySelectorAll('button')].find((b) => b.textContent?.trim() === label)
  if (!button) throw new Error(`no button ${label}`)
  button.click()
  await settle()
}
const save = press
const showOthers = () => press('顯示 SSL Check 位址')

beforeEach(() => {
  inventory.mockResolvedValue(READ)
  createBinding.mockResolvedValue(BOUND)
  updateBinding.mockResolvedValue(BOUND)
})
afterEach(() => {
  app?.unmount()
  el.remove()
  vi.clearAllMocks()
})

describe('M5 WP-4j adding a FortiADC binding by virtual server', () => {
  it('offers the virtual servers with their VDOM, and never says `global`', async () => {
    await open([])
    expect(optionsOf(0)).toEqual(['Virtual Server'])
    expect(optionsOf(1)).toEqual(['www-vs (root)', 'api-vs (vd1)', 'www-vs (vd1)'])
    await pick(1, 'vd1: www-vs')
    expect(text()).toContain('p2')
    expect(text()).not.toContain('p1')
    expect(text()).not.toMatch(/global|全域/)
  })

  it("selects the certificate in use, under the library's name, and fills in the address", async () => {
    await open([])
    await pick(1, 'vd1: www-vs')
    expect(certificate()).toBe('c-www')
    expect(text()).toContain('www.example.com（第 3 版）')
    expect(text()).toContain('設備上的名稱：www-20270202')
    // The other virtual server of the group is named before saving.
    expect(text()).toContain('www-vs (root) 共用設備上的同一張憑證')
    // Each of the two has its own address (M5 WP-4m); the other's on request (WP-4m2).
    expect(address()).toEqual({ 'www-vs (vd1)': '172.16.0.164:443' })
    await showOthers()
    expect(address()).toEqual({
      'www-vs (root)': '10.16.0.64:443',
      'www-vs (vd1)': '172.16.0.164:443',
    })
    await type('www-vs (vd1)', 'www.example.com@172.16.0.164:443')
    await type('www-vs (root)', '')
    await save('新增')
    expect(createBinding).toHaveBeenCalledWith('t1', {
      service: 'cert_group',
      scope: SHARED,
      certificate_id: 'c-www',
      confirms: [
        { server: 'root: www-vs', confirm: null },
        { server: 'vd1: www-vs', confirm: 'www.example.com@172.16.0.164:443' },
      ],
    })
  })

  it("warns of another virtual server's address, naming the one it is entered for", async () => {
    await open([])
    expect(text()).not.toContain('SSL Check 位址')
    await pick(1, 'vd1: www-vs')
    expect(text()).not.toContain('這個位址不是')
    await type('www-vs (vd1)', 'www.example.com@10.16.0.64:443')
    expect(text()).toContain('這個位址不是「www-vs (vd1)」，設備上的位址是 172.16.0.164:443')
  })

  it('asks for one address for a group typed in that the read does not have', async () => {
    await open([])
    const manual = el.querySelector<HTMLElement>('[role="switch"]')
    manual?.click()
    await settle()
    expect(address()).toEqual({})
    expect(text()).toContain('SSL Check 位址')
  })

  it('keeps a certificate the person chose, and asks for one the library does not have', async () => {
    await open([])
    await pick(1, 'vd1: api-vs')
    expect(certificate()).toBeNull()
    await pick(1, 'vd1: www-vs')
    expect(certificate()).toBe('c-www')
    await pick(1, 'vd1: api-vs')
    expect(certificate()).toBeNull()
    await pick(2, 'c-other')
    await pick(1, 'vd1: www-vs')
    expect(certificate()).toBe('c-other')
  })

  it('opens the binding a virtual server already has, and saves into it', async () => {
    await open([BOUND])
    await pick(1, 'vd1: www-vs')
    expect(text()).toContain('這個 Virtual Server 已經綁定憑證「www.example.com」')
    expect(text()).toContain('www-vs (root) 共用設備上的同一張憑證')
    expect(certificate()).toBe('c-www')
    // What is stored, also that one is not checked.
    await showOthers()
    expect(address()).toEqual({
      'www-vs (root)': 'www.example.com@10.16.0.64:443',
      'www-vs (vd1)': '',
    })
    await pick(2, 'c-other')
    await save('儲存')
    expect(createBinding).not.toHaveBeenCalled()
    // The addresses did not change: they are not sent.
    expect(updateBinding).toHaveBeenCalledWith('b1', { certificate_id: 'c-other' })
  })

  it('goes back to adding when another virtual server is picked', async () => {
    await open([BOUND])
    await pick(1, 'root: www-vs')
    await pick(1, 'vd1: api-vs')
    expect(certificate()).toBeNull()
    expect(address()).toEqual({ 'api-vs (vd1)': '172.16.0.165:443' })
    expect(text()).not.toContain('共用設備上的同一張憑證')
    await pick(2, 'c-other')
    await save('新增')
    expect(createBinding).toHaveBeenCalledTimes(1)
    expect(updateBinding).not.toHaveBeenCalled()
  })

  it('names the virtual servers of a binding being changed, never `global`', async () => {
    const usage = { used_by: ['root: www-vs', 'vd1: www-vs'], read_at: READ.read_at ?? '' }
    await open([BOUND], { ...BOUND, usage }, 'vd1: www-vs')
    expect(text()).toContain('www-vs (root) 共用設備上的同一張憑證')
    expect(text()).not.toMatch(/global|全域/)
    // The edited row's own, with its place on the device (M5 WP-4m2).
    expect(address()).toEqual({ 'www-vs (vd1)': '' })
    for (const step of ['設備上的位置', 'p2', 'sites', 'www.example.com（第 3 版）']) {
      expect(text()).toContain(step)
    }
    expect(text()).not.toContain('p1')
    await type('www-vs (vd1)', 'www.example.com@172.16.0.164:443')
    await save('儲存')
    expect(updateBinding).toHaveBeenCalledWith('b1', {
      confirms: [
        { server: 'root: www-vs', confirm: 'www.example.com@10.16.0.64:443' },
        { server: 'vd1: www-vs', confirm: 'www.example.com@172.16.0.164:443' },
      ],
    })
  })

  it("shows another server's address by itself when it is not where the device has it", async () => {
    const usage = { used_by: ['root: www-vs', 'vd1: www-vs'], read_at: READ.read_at ?? '' }
    const checks = [
      { server: 'root: www-vs', confirm: '10.16.0.64:443' },
      { server: 'vd1: www-vs', confirm: '10.16.0.64:443' },
    ]
    const wrong = { ...BOUND, checks, usage } as unknown as Binding
    await open([wrong], wrong, 'root: www-vs')
    expect(address()).toEqual({
      'www-vs (root)': '10.16.0.64:443',
      'www-vs (vd1)': '10.16.0.64:443',
    })
    expect(text()).toContain('這個位址不是「www-vs (vd1)」，設備上的位址是 172.16.0.164:443')
    // Corrected, it does not disappear under the cursor.
    await type('www-vs (vd1)', '172.16.0.164:443')
    expect(address()['www-vs (vd1)']).toBe('172.16.0.164:443')
    await press('收起')
    expect(address()).toEqual({ 'www-vs (root)': '10.16.0.64:443' })
  })

  it('has no steps for a place the last read does not have, and still saves', async () => {
    const usage = { used_by: ['root: old-vs'], read_at: READ.read_at ?? '' }
    const scope = { group: 'deleted', member: 2, vdom: 'root' }
    const old = { ...BOUND, scope, checks: [], usage } as unknown as Binding
    await open([old], old, 'root: old-vs')
    expect(text()).toContain('old-vs (root) · 成員 2')
    expect(text()).not.toContain('設備上的位置')
    await pick(1, 'c-other')
    await save('儲存')
    expect(updateBinding).toHaveBeenCalledTimes(1)
  })

  it('replaces the one address of a binding from before, and says which (M5 WP-4m)', async () => {
    const usage = { used_by: ['root: www-vs', 'vd1: www-vs'], read_at: READ.read_at ?? '' }
    const before = { ...BOUND, checks: [], confirm: 'www.example.com:443', usage }
    await open([before], before)
    expect(text()).toContain('原本的 SSL Check 位址 www.example.com:443 沒有對應到')
    await save('儲存')
    expect(updateBinding).toHaveBeenCalledWith('b1', {
      confirms: [
        { server: 'root: www-vs', confirm: '10.16.0.64:443' },
        { server: 'vd1: www-vs', confirm: '172.16.0.164:443' },
      ],
    })
  })
})

describe('M5 WP-4k adding a certificate for another domain (SNI)', () => {
  const ADD = '加一張其他網域的憑證（SNI）'
  /** The switch after its label (the hint names it too, elsewhere). */
  async function toggle(): Promise<void> {
    const [first] = el.querySelectorAll<HTMLElement>('[role="switch"]')
    first?.click()
    await settle()
  }

  it('asks after a virtual server is picked, off at first, also when it has a binding', async () => {
    await open([BOUND])
    expect(text()).not.toContain(ADD)
    await pick(1, 'vd1: www-vs')
    expect(text()).toContain(ADD)
    expect(text()).toContain('這個 Virtual Server 已經綁定憑證')
    await toggle()
    // Another binding, not a change of the one there.
    expect(text()).not.toContain('這個 Virtual Server 已經綁定憑證')
    expect(certificate()).toBeNull()
    // Asked again for each server.
    await pick(1, 'vd1: api-vs')
    expect(text()).not.toContain('推送時新增')
  })

  it('shows the new member with those that stay, and sends it with a domain', async () => {
    await open([BOUND])
    await pick(1, 'vd1: www-vs')
    await toggle()
    expect(text()).toContain('成員2推送時新增')
    expect(text()).toContain('群組裡現有的憑證（不會變動）www.example.com（第 3 版） · 成員 1')
    expect(text()).toContain('www-vs (root) 使用同一個憑證群組')
    await pick(2, 'c-other')
    expect(address()).toEqual({ 'www-vs (vd1)': 'other.example.com@172.16.0.164:443' })
    expect(text()).not.toContain('設備依網域選用這張憑證，位址前面要有它的網域')
    await save('新增')
    expect(updateBinding).not.toHaveBeenCalled()
    expect(createBinding).toHaveBeenCalledWith('t1', {
      service: 'cert_group',
      scope: { ...SHARED, member: 2 },
      adds_entry: true,
      certificate_id: 'c-other',
      confirms: [
        { server: 'root: www-vs', confirm: 'other.example.com@10.16.0.64:443' },
        { server: 'vd1: www-vs', confirm: 'other.example.com@172.16.0.164:443' },
      ],
    })
  })

  it('goes back to replacing when switched off', async () => {
    await open([])
    await pick(1, 'vd1: www-vs')
    await toggle()
    await pick(2, 'c-other')
    await toggle()
    expect(text()).not.toContain('推送時新增')
    expect(address()).toEqual({ 'www-vs (vd1)': '172.16.0.164:443' })
    await save('新增')
    expect(createBinding.mock.calls[0]?.[1]).toMatchObject({ scope: SHARED })
    expect(createBinding.mock.calls[0]?.[1]).not.toHaveProperty('adds_entry')
  })

  it('asks for the domain of a wildcard certificate, also of the other servers', async () => {
    await open([])
    await pick(1, 'vd1: www-vs')
    await toggle()
    await pick(2, 'c-wild')
    expect(address()).toEqual({
      'www-vs (root)': '10.16.0.64:443',
      'www-vs (vd1)': '172.16.0.164:443',
    })
    expect(text()).toContain('這張憑證的網域：*.example.org')
    await type('www-vs (root)', 'www.example.org@10.16.0.64:443')
    await type('www-vs (vd1)', 'www.example.org@172.16.0.164:443')
    expect(text()).not.toContain('這張憑證的網域：')
  })

  it('shows where a binding not pushed yet will be, and warns when its domain changes', async () => {
    const usage = { used_by: ['vd1: api-vs'], read_at: READ.read_at ?? '' }
    const added = {
      ...BOUND,
      scope: { ...OWN, member: 2 },
      adds_entry: true,
      certificate_id: 'c-wild',
      certificate_name: 'wildcard',
      checks: [{ server: 'vd1: api-vs', confirm: 'api.example.org@172.16.0.165:443' }],
      usage,
    } as unknown as Binding
    await open([added], added, 'vd1: api-vs')
    expect(text()).toContain('成員2推送時新增')
    expect(text()).toContain('by-hand · 成員 1')
    expect(text()).not.toContain(ADD)
    expect(text()).not.toContain('這張憑證的網域：')
    await pick(1, 'c-other')
    expect(text()).toContain('這張憑證的網域：other.example.com')
  })
})
