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
              client_auth: false,
              chain_length: 1,
            },
          },
          {
            id: 'c-wild',
            name: 'wildcard',
            site_ids: [],
            current_version: {
              subject_dn: 'O=Example',
              san: [{ type: 'dns', value: '*.example.org' }],
              server_auth: false,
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
  kind: DeviceKind = KIND,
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
        kind,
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
    expect(text()).toContain('共用憑證的 Virtual Server：www-vs (root)')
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
    expect(text()).toContain('共用憑證的 Virtual Server：www-vs (root)')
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
    expect(text()).not.toContain('共用憑證的 Virtual Server')
    await pick(2, 'c-other')
    await save('新增')
    expect(createBinding).toHaveBeenCalledTimes(1)
    expect(updateBinding).not.toHaveBeenCalled()
  })

  it('names the virtual servers of a binding being changed, never `global`', async () => {
    const usage = { used_by: ['root: www-vs', 'vd1: www-vs'], read_at: READ.read_at ?? '' }
    await open([BOUND], { ...BOUND, usage }, 'vd1: www-vs')
    expect(text()).toContain('共用憑證的 Virtual Server：www-vs (root)')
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
  const ADD = 'SNI-加一張其他網域憑證'
  /** The first switch of the form: the one of `ADD`, unless a group can be created. */
  async function toggle(): Promise<void> {
    const [first] = el.querySelectorAll<HTMLElement>('[role="switch"]')
    first?.click()
    await settle()
  }

  it('asks after a virtual server is picked, off at first, also when it has a binding', async () => {
    await open([BOUND])
    expect(text()).not.toContain(ADD)
    await pick(1, 'vd1: www-vs')
    // WP-4s S-9: the switch, its text after it, what it means below.
    const [field] = el.querySelectorAll('.switch-field')
    expect([...(field?.children ?? [])].map((c) => c.textContent)).toEqual([
      ADD,
      expect.stringMatching(/^關閉：更換使用中的憑證。開啟：/),
    ])
    expect(field?.querySelector('.switch-line')?.firstElementChild?.getAttribute('role')).toBe(
      'switch',
    )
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
    expect(text()).toContain('也會多這張憑證的 Virtual Server：www-vs (root)')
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

describe('M5 WP-4r a virtual server that refuses clients without a domain', () => {
  const places = READ.inventory?.scopes.cert_group ?? []
  const API = 'api-vs (vd1)'
  const strict = {
    ...READ,
    inventory: {
      truncated: false,
      scopes: {
        cert_group: places.map((p) =>
          p.scope.group === OWN.group
            ? { ...p, details: { ...p.details, client_sni: 'enable' } }
            : p,
        ),
      },
    },
  } as unknown as TargetInventory

  it("gets the certificate's domain before its address", async () => {
    inventory.mockResolvedValue(strict)
    await open([])
    await pick(1, 'vd1: api-vs')
    await pick(2, 'c-other')
    expect(address()).toEqual({ [API]: 'other.example.com@172.16.0.165:443' })
    expect(text()).not.toContain('Client SNI Required，')
    await save('新增')
    expect(createBinding.mock.calls[0]?.[1]).toMatchObject({
      confirms: [{ server: 'vd1: api-vs', confirm: 'other.example.com@172.16.0.165:443' }],
    })
  })

  it('warns about an IP alone, and about a wildcard that gives no domain', async () => {
    inventory.mockResolvedValue(strict)
    await open([])
    await pick(1, 'vd1: api-vs')
    await pick(2, 'c-other')
    await type(API, '172.16.0.165:443')
    expect(text()).toContain('這個 Virtual Server 開著 Client SNI Required，只填 IP 會連不到')
    expect(text()).toContain('這張憑證的網域：other.example.com')
    // Without an address nothing is checked.
    await type(API, '')
    expect(text()).not.toContain('Client SNI Required，')
    await type(API, '172.16.0.165:443')
    await pick(2, 'c-wild')
    expect(text()).toContain('這張憑證的網域：*.example.org')
    await type(API, 'www.example.org@172.16.0.165:443')
    expect(text()).not.toContain('Client SNI Required，')
  })

  it('leaves the other virtual servers with the address alone', async () => {
    await open([])
    await pick(1, 'vd1: api-vs')
    await pick(2, 'c-other')
    expect(address()).toEqual({ [API]: '172.16.0.165:443' })
    expect(text()).not.toContain('Client SNI Required，')
  })
})

describe('M5 WP-4p a certificate group of its own, and where the certificate is kept', () => {
  const HOMES = { ...KIND, shared_places: { cert_group: ['vdom', 'global'] } } as DeviceKind
  const LABEL = '為這個 Virtual Server 建立自己的憑證群組'
  const CREATED = 'crx-p2_vd1_certgrp'
  const WWW = 'vd1: www-vs'
  const own = (member: number) => ({ group: CREATED, member, vdom: 'vd1' })
  const places = READ.inventory?.scopes.cert_group ?? []
  const second = {
    scope: { ...SHARED, member: 2 },
    details: { ...places[0]?.details, certificate: 'mail-20270303' },
    used_by: places[0]?.used_by ?? [],
    unsupported: null,
  }
  const created = (member: number, certificate: string) => ({
    scope: own(member),
    details: {
      certificate,
      profile: 'p2',
      addresses: '172.16.0.164:443',
      replaced_group: 'sites',
      ...(member === 1 ? { default: 'enable' } : {}),
    },
    used_by: [WWW],
    unsupported: null as string | null,
  })
  const one = created(1, 'www-20270202')
  const read = (...options: unknown[]) =>
    ({
      ...READ,
      inventory: { truncated: false, scopes: { cert_group: [...places, ...options] } },
    }) as unknown as TargetInventory
  const adding = (bindings: Binding[] = []) => open(bindings, null, null, HOMES)
  const switches = () => [...el.querySelectorAll<HTMLElement>('[role="switch"]')]
  async function toggle(at: number): Promise<void> {
    switches()[at]?.click()
    await settle()
  }
  /** The virtual servers under the switch. */
  const listed = () =>
    [...el.querySelectorAll('.switch-field li')].map((item) => item.textContent?.trim())
  const sent = () => createBinding.mock.calls[0]?.[1] as Record<string, unknown>

  it('is what a virtual server of a shared group gets, also when that group is bound', async () => {
    inventory.mockResolvedValue(read(one))
    await adding([BOUND])
    expect(text()).not.toContain(LABEL)
    await pick(1, WWW)
    expect(switches()[0]?.getAttribute('aria-checked')).toBe('true')
    expect(text()).toContain(LABEL)
    expect(text()).toContain(`推送時建立憑證群組\n「${CREATED}」`)
    expect(text()).toContain(`憑證群組${CREATED}推送時建立`)
    // A binding of its own; the other virtual server is not in it.
    expect(text()).not.toContain('已經綁定憑證')
    expect(text()).not.toContain('共用憑證的 Virtual Server')
    expect(address()).toEqual({ 'www-vs (vd1)': '172.16.0.164:443' })
    await save('新增')
    expect(createBinding).toHaveBeenCalledWith('t1', {
      service: 'cert_group',
      scope: own(1),
      certificate_id: 'c-www',
      confirms: [{ server: WWW, confirm: '172.16.0.164:443' }],
    })
    expect(updateBinding).not.toHaveBeenCalled()
  })

  it('changes the shared group when switched off, and asks again for the next server', async () => {
    inventory.mockResolvedValue(read(one))
    await adding([BOUND])
    await pick(1, WWW)
    await toggle(0)
    expect(text()).toContain('這個 Virtual Server 已經綁定憑證「www.example.com」')
    expect(text()).toContain('共用憑證的 Virtual Server：www-vs (root)')
    expect(text()).not.toContain('推送時建立憑證群組')
    // Its group is its own already.
    await pick(1, 'vd1: api-vs')
    expect(text()).not.toContain(LABEL)
    await pick(1, WWW)
    expect(switches()[0]?.getAttribute('aria-checked')).toBe('true')
  })

  it('opens the binding whose next push creates the group', async () => {
    inventory.mockResolvedValue(read(one))
    const pending = { ...BOUND, id: 'b2', scope: own(1), checks: [] } as unknown as Binding
    await adding([pending])
    await pick(1, WWW)
    expect(text()).toContain('這個 Virtual Server 已經綁定憑證「www.example.com」')
    await save('儲存')
    expect(updateBinding).toHaveBeenCalledTimes(1)
  })

  it('takes over the other certificates of the group (SNI)', async () => {
    inventory.mockResolvedValue(read(second, one, created(2, 'mail-20270303')))
    await adding()
    await pick(1, WWW)
    expect(optionsOf(2)).toEqual([
      'www.example.com（第 3 版） · 成員 1 · 預設',
      'mail-20270303 · 成員 2',
    ])
    await pick(2, JSON.stringify([['group', CREATED], ['member', 2], ['vdom', 'vd1']]))
    expect(text()).toContain('從原本的群組帶過來的憑證')
    expect(text()).toContain('請各自新增綁定）www.example.com（第 3 版） · 成員 1 · 預設')
    await pick(3, 'c-other')
    await save('新增')
    expect(sent()).toMatchObject({ scope: own(2), certificate_id: 'c-other' })
  })

  it('can get another certificate beside those it takes over', async () => {
    inventory.mockResolvedValue(read(second, one, created(2, 'mail-20270303')))
    await adding()
    await pick(1, WWW)
    await toggle(1)
    expect(text()).toContain(`憑證群組${CREATED}推送時建立`)
    expect(text()).toContain('成員3推送時新增')
    expect(text()).toContain(`推送時建立憑證群組\n「${CREATED}」`)
    await pick(2, 'c-other')
    await save('新增')
    expect(sent()).toEqual({
      service: 'cert_group',
      scope: own(3),
      adds_entry: true,
      certificate_id: 'c-other',
      confirms: [{ server: WWW, confirm: 'other.example.com@172.16.0.164:443' }],
    })
  })

  it('is one for all virtual servers of the profile, and says which (M5 WP-4u)', async () => {
    const both = {
      ...one,
      details: {
        ...one.details,
        server_profiles: 'p2;p2',
        addresses: '172.16.0.164:443;172.16.0.166:443',
      },
      used_by: [WWW, 'vd1: www-vs-166'],
    }
    inventory.mockResolvedValue(read(both))
    await adding()
    await pick(1, WWW)
    expect(text()).toContain('為共用 Client SSL Profile 的 2 個 Virtual Server 建立憑證群組')
    expect(listed()).toEqual(['www-vs (vd1)', 'www-vs-166 (vd1)'])
    expect(text()).toContain('共用憑證的 Virtual Server：www-vs-166 (vd1)')
    await save('新增')
    expect(sent()).toMatchObject({
      scope: own(1),
      confirms: [
        { server: WWW, confirm: '172.16.0.164:443' },
        { server: 'vd1: www-vs-166', confirm: '172.16.0.166:443' },
      ],
    })
  })

  it('names the first ones of many virtual servers', async () => {
    const many = Array.from({ length: 7 }, (_, i) => `vd1: site-${i}`)
    inventory.mockResolvedValue(read({ ...one, used_by: [WWW, ...many] }))
    await adding()
    await pick(1, WWW)
    expect(listed()).toEqual([
      'www-vs (vd1)',
      ...[0, 1, 2, 3].map((i) => `site-${i} (vd1)`),
      '等 8 個',
    ])
    expect(text()).toContain('共用憑證的 Virtual Server：site-0 (vd1)')
    expect(text()).toContain('site-4 (vd1) 等 7 個')
  })

  it('is refused for too many virtual servers, and by a read from before WP-4u', async () => {
    const both = { ...one, used_by: [WWW, 'vd1: www-vs-166'] }
    inventory.mockResolvedValue(read({ ...both, unsupported: 'too_many_servers' }))
    await adding()
    await pick(1, WWW)
    expect(text()).toContain('超過 100 個 Virtual Server 使用同一個 Client SSL Profile')
    expect(text()).not.toContain('為共用 Client SSL Profile 的')
    inventory.mockResolvedValue(read({ ...both, unsupported: 'shared_profile' }))
    await press('從設備讀取')
    expect(text()).toContain('請按「從設備讀取」重新讀取後再選')
    // The shared group can still be changed.
    await save('新增')
    expect(sent()).toMatchObject({ scope: SHARED })
  })

  it('is offered as soon as a new read of the device tells of it', async () => {
    await adding()
    await pick(1, WWW)
    expect(text()).not.toContain(LABEL)
    inventory.mockResolvedValue(read(one))
    await press('從設備讀取')
    expect(text()).toContain(LABEL)
    await save('新增')
    expect(sent()).toMatchObject({ scope: own(1) })
  })

  it('keeps the certificate in the VDOM unless Global is chosen', async () => {
    inventory.mockResolvedValue(read(one))
    await adding()
    expect(text()).not.toContain('憑證放在')
    await pick(1, WWW)
    expect(optionsOf(3)).toEqual(['vd1（只有這個 VDOM 使用）', 'Global（所有 VDOM 共用）'])
    expect(selects()[3]?.dataset.value).toBe('vdom')
    expect(text()).toContain('設備上的名稱會加上 VDOM')
    await pick(3, 'global')
    expect(text()).toContain('設備上的名稱以 g_ 開頭')
    await save('新增')
    expect(sent()).toMatchObject({ scope: own(1), shared_store: true })
  })

  it('has no choice for a group of Global, and starts over with another server', async () => {
    inventory.mockResolvedValue(read(one))
    await adding()
    await pick(1, WWW)
    await pick(3, 'global')
    await toggle(0)
    expect(optionsOf(3)).toEqual(['Global（所有 VDOM 共用）'])
    expect(text()).toContain('這個憑證群組建在 Global')
    await save('新增')
    expect(sent()).not.toHaveProperty('shared_store')
    await adding()
    await pick(1, 'vd1: api-vs')
    expect(selects()[3]?.dataset.value).toBe('vdom')
  })

  it('shows where a binding keeps its certificate, which cannot be changed', async () => {
    const kept = { ...BOUND, scope: OWN, shared_store: true, checks: [] } as unknown as Binding
    await open([kept], kept, 'vd1: api-vs', HOMES)
    expect(selects()[2]?.dataset.value).toBe('global')
    expect(text()).toContain('建立後不能修改；要換位置請刪除這個綁定再新增。')
    await save('儲存')
    expect(updateBinding.mock.calls[0]?.[1]).not.toHaveProperty('shared_store')
  })

  it('does not ask on a unit without virtual domains', async () => {
    const plain = {
      scope: { group: 'sites', member: 1, vdom: 'root' },
      details: { certificate: 'by-hand', profile: 'p' },
      used_by: ['www-vs'],
      unsupported: null,
    }
    inventory.mockResolvedValue({
      ...READ,
      inventory: { truncated: false, scopes: { cert_group: [plain] } },
    })
    await adding()
    await pick(1, 'www-vs')
    expect(text()).not.toContain('憑證放在')
  })
})

describe('M5 WP-4n settings that name a certificate themselves', () => {
  const vdom = { type: 'string', title: 'VDOM', default: 'root' }
  const DIRECT = {
    ...KIND,
    services: ['cert_group', 'server_ssl', 'dns_tls'],
    unseen: ['server_ssl'],
    shared_places: { server_ssl: ['vdom', 'global'], dns_tls: ['vdom', 'global'] },
    scopes: {
      ...KIND.scopes,
      server_ssl: {
        type: 'object',
        properties: { profile: { type: 'string', title: 'Profile' }, vdom },
        required: ['profile'],
      },
      dns_tls: { type: 'object', properties: { vdom } },
    },
  } as unknown as DeviceKind
  const BACKEND = { profile: 'backend', vdom: 'vd1' }
  const profile = {
    scope: BACKEND,
    details: { certificate: 'www-20270202', pools: 'pool-1' },
    used_by: ['vd1: www-vs'],
    unsupported: null,
  }
  const spare = {
    scope: { profile: 'spare', vdom: 'root' },
    details: {},
    used_by: [],
    unsupported: null,
  }
  const setting = (place: string, details: Record<string, string> = {}) => ({
    scope: { vdom: place },
    details,
    used_by: [],
    unsupported: null,
  })
  const reads = (scopes: Record<string, unknown[]>) =>
    inventory.mockResolvedValue({ ...READ, inventory: { truncated: false, scopes } })
  /** A scope as the select has it. */
  const key = (scope: Record<string, string>) =>
    JSON.stringify(Object.entries(scope).sort(([a], [b]) => a.localeCompare(b)))
  async function adding(service: string, bindings: Binding[] = []): Promise<void> {
    await open(bindings, null, null, DIRECT)
    await pick(0, service)
  }

  it('picks a profile with what uses it, and asks for no SSL Check address', async () => {
    reads({ server_ssl: [profile, spare] })
    await adding('server_ssl')
    expect(optionsOf(1)).toEqual([
      'backend (vd1) · 被 www-vs (vd1) 使用',
      'spare (root) · 沒有找到使用它的 Virtual Server',
    ])
    expect(text()).toContain('只列出自己建立的 Profile')
    // Nothing picked yet: `root` is not taken for granted.
    await pick(2, 'c-other')
    await save('新增')
    // The old hint fades out first.
    await vi.waitFor(() => expect(text()).toContain('請先選擇 Real Server SSL Profile'))
    expect(createBinding).not.toHaveBeenCalled()

    await pick(1, key(BACKEND))
    for (const step of ['pool-1', 'www-vs (vd1)', 'www.example.com（第 3 版）']) {
      expect(text()).toContain(step)
    }
    expect(el.querySelector('input[placeholder*="@"]')).toBeNull()
    expect(text()).toContain('這張憑證只有後端伺服器看得到')
    expect(text()).toContain('沒有「用戶端驗證」用途')
    expect(text()).toContain('後端伺服器要自己裝有這張憑證的中繼憑證')
    await pick(3, 'global')
    await save('新增')
    expect(createBinding).toHaveBeenCalledWith('t1', {
      service: 'server_ssl',
      scope: BACKEND,
      shared_store: true,
      certificate_id: 'c-other',
    })
  })

  it('warns of a profile nothing uses', async () => {
    reads({ server_ssl: [profile, spare] })
    await adding('server_ssl')
    await pick(1, key(spare.scope))
    expect(text()).toContain('推上去可能沒有作用')
  })

  it('opens the binding a profile already has', async () => {
    const bound = { ...BOUND, service: 'server_ssl', scope: BACKEND, checks: [] } as Binding
    reads({ server_ssl: [profile] })
    await adding('server_ssl', [bound])
    await pick(1, key(BACKEND))
    expect(text()).toContain('這個位置已經綁定憑證「www.example.com」')
    await pick(2, 'c-other')
    await save('儲存')
    expect(updateBinding).toHaveBeenCalledWith('b1', { certificate_id: 'c-other' })
  })

  it('shows the profile of a binding being changed', async () => {
    const bound = { ...BOUND, service: 'server_ssl', scope: BACKEND, checks: [] } as Binding
    reads({ server_ssl: [profile] })
    await open([bound], bound, null, DIRECT)
    expect(text()).toContain('backend (vd1)')
    expect(text()).toContain('pool-1')
    expect(text()).toContain('沒有 SSL Check 位址')
  })

  it('says what to do when there is no profile to bind, or no DNS setting', async () => {
    reads({ server_ssl: [], dns_tls: [] })
    await adding('server_ssl')
    expect(text()).toContain('請先在 FortiADC 複製一份')
    await pick(0, 'dns_tls')
    expect(text()).toContain('沒有 DNS over TLS 或 DNS over HTTPS 的憑證設定')
  })

  /** The one SSL Check address of a service without virtual servers. */
  const checkField = () => {
    const input = el.querySelector<HTMLInputElement>('input[placeholder*="@"]')
    if (!input) throw new Error('no address')
    return input
  }
  async function typeCheck(value: string): Promise<void> {
    const input = checkField()
    input.value = value
    input.dispatchEvent(new Event('input'))
    await settle()
  }

  it('picks the only DNS setting by itself and fills in the SSL Check address', async () => {
    reads({ dns_tls: [setting('root', { dot: '8853' })] })
    await adding('dns_tls')
    expect(optionsOf(1)).toEqual([
      'DNS over TLS/HTTPS · DNS over TLS：埠 8853 · DNS over HTTPS：未開啟',
    ])
    expect(text()).not.toContain('可以先放好憑證')
    expect(text()).toContain('DNS over TLS 填 網域@IP:853')
    expect(text()).not.toContain('憑證放在')
    expect(checkField().value).toBe('10.16.0.164:8853')
    await pick(2, 'c-other')
    expect(checkField().value).toBe('other.example.com@10.16.0.164:8853')
    expect(text()).toContain('推送時不會附上中繼憑證')
    expect(text()).not.toContain('用戶端驗證')
    await save('新增')
    expect(createBinding).toHaveBeenCalledWith('t1', {
      service: 'dns_tls',
      scope: { vdom: 'root' },
      certificate_id: 'c-other',
      confirm: 'other.example.com@10.16.0.164:8853',
    })
  })

  it('keeps a typed DNS address, and leaves out one of another service', async () => {
    reads({ dns_tls: [setting('root', { dot: '853' })], server_ssl: [profile] })
    await adding('dns_tls')
    await typeCheck('dns.example.com@172.16.0.9:853')
    await pick(2, 'c-other')
    expect(checkField().value).toBe('dns.example.com@172.16.0.9:853')
    await typeCheck('')
    await save('新增')
    expect(createBinding.mock.calls[0]?.[1]).toMatchObject({ confirm: null })
  })

  it('refuses a certificate that is not for servers', async () => {
    reads({ dns_tls: [setting('root', { dot: '853' })] })
    await adding('dns_tls')
    await pick(2, 'c-wild')
    expect(text()).toContain('沒有「伺服器驗證」用途')
    await save('新增')
    expect(createBinding).not.toHaveBeenCalled()
    await pick(2, 'c-other')
    expect(text()).not.toContain('沒有「伺服器驗證」用途')
  })

  it('keeps the address of the DNS binding a setting already has', async () => {
    const confirm = 'dns.example.com@172.16.0.9:853'
    const bound = {
      ...BOUND,
      service: 'dns_tls',
      scope: { vdom: 'root' },
      checks: [],
      confirm,
    } as Binding
    // Switched off since: the binding can still be changed.
    reads({ dns_tls: [setting('root')] })
    await adding('dns_tls', [bound])
    expect(checkField().value).toBe(confirm)
    await pick(2, 'c-other')
    await save('儲存')
    expect(updateBinding).toHaveBeenCalledWith('b1', { certificate_id: 'c-other', confirm })
  })

  it('asks for the VDOM of the DNS setting, and adds nothing while DNS is off there', async () => {
    reads({ dns_tls: [setting('root', { dot: '853' }), setting('vd1')] })
    await adding('dns_tls')
    await pick(2, 'c-other')
    await save('新增')
    await vi.waitFor(() => expect(text()).toContain('請先選擇 DNS 設定的位置'))
    expect(createBinding).not.toHaveBeenCalled()
    await pick(1, key({ vdom: 'vd1' }))
    expect(text()).toContain('所以不能新增綁定')
    await save('新增')
    expect(createBinding).not.toHaveBeenCalled()
    await pick(1, key({ vdom: 'root' }))
    await save('新增')
    expect(createBinding.mock.calls[0]?.[1]).toMatchObject({ scope: { vdom: 'root' } })
  })
})
