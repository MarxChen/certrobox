import { createPinia, setActivePinia } from 'pinia'
import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest'
import { createApp, nextTick } from 'vue'

import { authApi, type Me } from '@/api/auth'
import { i18n } from '@/i18n'
import { useAuthStore } from '@/stores/auth'
import { usePreferencesStore } from '@/stores/preferences'

import { useTableColumns, type TableColumnDef } from './useTableColumns'

interface Row {
  id: number
}

const DEFS: TableColumnDef<Row>[] = [
  { key: 'ts', title: 'Time', defaultVisible: true, defaultExport: true, defaultWidth: 180 },
  { key: 'action', title: 'Action', defaultVisible: true, defaultExport: true, defaultWidth: 200 },
  { key: 'hash', title: 'Hash', defaultVisible: false, defaultExport: true, defaultWidth: 160 },
]

function me(): Me {
  return {
    id: 'u1',
    username: 'alice',
    display_name: null,
    email: null,
    tenant_id: null,
    totp_enabled: false,
    must_change_password: false,
    can_edit_own_trusted_ips: false,
    roles: [],
    permissions: [],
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

/** Run the composable inside a real (tiny) app so useI18n and Pinia work. */
function setup(
  tableKey = 'audit_log',
  defs: TableColumnDef<Row>[] = DEFS,
): ReturnType<typeof useTableColumns<Row>> {
  let result: ReturnType<typeof useTableColumns<Row>> | undefined
  const pinia = createPinia()
  setActivePinia(pinia)
  vi.spyOn(window, 'matchMedia').mockReturnValue({
    matches: false,
    addEventListener: () => undefined,
  } as unknown as MediaQueryList)
  useAuthStore().me = me()
  const app = createApp({
    setup() {
      result = useTableColumns<Row>(tableKey, () => defs)
      return () => null
    },
  })
  app.use(pinia).use(i18n).mount(document.createElement('div'))
  if (!result) throw new Error('composable did not run')
  return result
}

beforeEach(() => {
  vi.useFakeTimers()
  vi.spyOn(authApi, 'updatePreferences').mockResolvedValue(me().preferences)
})

afterEach(() => {
  vi.useRealTimers()
  vi.restoreAllMocks()
})

describe('useTableColumns', () => {
  it('builds the visible columns in order, at their widths', () => {
    const ctl = setup()
    expect(ctl.tableColumns.value.map((c) => ('key' in c ? c.key : null))).toEqual(['ts', 'action'])
    expect(ctl.scrollX.value).toBe(380)
    expect(ctl.exportKeys.value).toEqual(['ts', 'action', 'hash'])
    expect(ctl.isDefault.value).toBe(true)
  })

  it('stores changes in the preferences and restores the defaults', async () => {
    const ctl = setup()
    const prefs = usePreferencesStore()
    ctl.set('hash', 'visible', true)
    ctl.move('hash', -2)
    ctl.set('action', 'export', false)
    await nextTick()
    expect(ctl.columns.value.map((c) => c.key)).toEqual(['hash', 'ts', 'action'])
    expect(ctl.exportKeys.value).toEqual(['hash', 'ts'])
    expect(prefs.tableLayout('audit_log')?.columns).toEqual([
      { key: 'hash', visible: true, export: true },
      { key: 'ts', visible: true, export: true },
      { key: 'action', visible: true, export: false },
    ])
    ctl.moveTo('action', 'hash')
    expect(ctl.columns.value.map((c) => c.key)).toEqual(['action', 'hash', 'ts'])

    ctl.reset()
    expect(prefs.tableLayout('audit_log')).toBeNull()
    expect(ctl.isDefault.value).toBe(true)
    await vi.advanceTimersByTimeAsync(1000)
    expect(authApi.updatePreferences).toHaveBeenCalledTimes(1)
    expect(authApi.updatePreferences).toHaveBeenCalledWith({ tables: { audit_log: null } })
  })

  it('keeps at least one visible and one exported column', () => {
    const ctl = setup()
    ctl.set('ts', 'visible', false)
    ctl.set('action', 'visible', false)
    expect(ctl.columns.value.filter((c) => c.visible).map((c) => c.key)).toEqual(['action'])
    expect(ctl.canSwitchOff('action', 'visible')).toBe(false)
    ctl.set('ts', 'export', false)
    ctl.set('action', 'export', false)
    ctl.set('hash', 'export', false)
    expect(ctl.exportKeys.value).toEqual(['hash'])
  })

  it('pins the name column left and the actions right', () => {
    const pinnedDefs: TableColumnDef<Row>[] = [
      { key: 'name', title: 'Name', defaultVisible: true, defaultWidth: 160, pin: 'start' },
      {
        key: 'note',
        title: 'Note',
        defaultVisible: true,
        defaultWidth: 200,
        className: 'crx-nowrap',
        align: 'right',
      },
      { key: 'extra', title: 'Extra', defaultVisible: true, defaultWidth: 100 },
      { key: 'actions', title: 'Actions', defaultVisible: true, defaultWidth: 120, pin: 'end' },
    ]
    const ctl = setup('users', pinnedDefs)
    expect(ctl.tableKey).toBe('users')
    expect(ctl.hasExport.value).toBe(false)
    const out = ctl.tableColumns.value.map((c) =>
      'key' in c ? [c.key, c.fixed, c.className, c.align] : null,
    )
    expect(out).toEqual([
      ['name', 'left', 'crx-col', undefined],
      ['note', undefined, 'crx-col crx-nowrap', 'right'],
      ['extra', undefined, 'crx-col', undefined],
      ['actions', 'right', 'crx-col', undefined],
    ])

    // Neither hidden nor moved; others cannot take their place.
    ctl.set('name', 'visible', false)
    ctl.move('actions', -1)
    ctl.moveTo('extra', 'name')
    expect(ctl.columns.value.map((c) => [c.key, c.visible])).toEqual([
      ['name', true],
      ['extra', true],
      ['note', true],
      ['actions', true],
    ])
    expect(ctl.canMove('extra', -1)).toBe(false)
    expect(ctl.canMove('extra', 1)).toBe(true)
  })

  it('a layout equal to the defaults is stored as "no layout"', () => {
    const ctl = setup()
    const prefs = usePreferencesStore()
    ctl.move('ts', 1)
    expect(prefs.tableLayout('audit_log')).not.toBeNull()
    ctl.move('ts', -1)
    expect(prefs.tableLayout('audit_log')).toBeNull()
  })
})
