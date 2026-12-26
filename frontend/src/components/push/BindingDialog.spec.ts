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
          { id: 'c-other', name: 'other.example.com', site_ids: [] },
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
  confirm: 'www.example.com@10.16.0.64:443',
} as unknown as Binding

let app: VueApp | null = null
let el: HTMLElement

async function settle(): Promise<void> {
  for (let i = 0; i < 8; i++) {
    await Promise.resolve()
    await nextTick()
  }
}

async function open(bindings: Binding[], binding: Binding | null = null): Promise<void> {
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
const address = () => [...el.querySelectorAll('input')].map((i) => i.value)
const text = () => el.textContent ?? ''

async function pick(at: number, value: string): Promise<void> {
  const select = selects()[at]
  if (!select) throw new Error(`no select ${at}`)
  select.value = value
  select.dispatchEvent(new Event('change'))
  await settle()
}
async function save(label: string): Promise<void> {
  const button = [...el.querySelectorAll('button')].find((b) => b.textContent?.trim() === label)
  if (!button) throw new Error(`no button ${label}`)
  button.click()
  await settle()
}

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
    expect(text()).toContain('www-vs (root) 也使用這張憑證')
    expect(address()).toContain('172.16.0.164:443')
    await save('新增')
    expect(createBinding).toHaveBeenCalledWith('t1', {
      service: 'cert_group',
      scope: SHARED,
      certificate_id: 'c-www',
      confirm: '172.16.0.164:443',
    })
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
    expect(text()).toContain('www-vs (root)、www-vs (vd1) 共用設備上的同一張憑證')
    expect(certificate()).toBe('c-www')
    expect(address()).toContain('www.example.com@10.16.0.64:443')
    await pick(2, 'c-other')
    await save('儲存')
    expect(createBinding).not.toHaveBeenCalled()
    expect(updateBinding).toHaveBeenCalledWith('b1', {
      certificate_id: 'c-other',
      confirm: 'www.example.com@10.16.0.64:443',
    })
  })

  it('goes back to adding when another virtual server is picked', async () => {
    await open([BOUND])
    await pick(1, 'root: www-vs')
    await pick(1, 'vd1: api-vs')
    expect(certificate()).toBeNull()
    expect(address()).toContain('172.16.0.165:443')
    expect(text()).not.toContain('共用設備上的同一張憑證')
    await pick(2, 'c-other')
    await save('新增')
    expect(createBinding).toHaveBeenCalledTimes(1)
    expect(updateBinding).not.toHaveBeenCalled()
  })

  it('names the virtual servers of a binding being changed, never `global`', async () => {
    const usage = { used_by: ['root: www-vs', 'vd1: www-vs'], read_at: READ.read_at ?? '' }
    await open([BOUND], { ...BOUND, usage })
    expect(text()).toContain('www-vs (root)、www-vs (vd1)')
    expect(text()).not.toMatch(/global|全域/)
    await save('儲存')
    expect(updateBinding).toHaveBeenCalledWith('b1', { confirm: BOUND.confirm })
  })
})
