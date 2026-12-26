import { describe, expect, it } from 'vitest'

import {
  MAX_COLUMN_WIDTH,
  MIN_COLUMN_WIDTH,
  canMove,
  canSwitchOff,
  clampWidth,
  defaultLayout,
  exportKeys,
  isDefaultLayout,
  moveItem,
  moveKeyTo,
  normalize,
  resolveLayout,
  toStored,
  type ColumnDef,
} from './layout'

const DEFS: ColumnDef[] = [
  { key: 'ts', defaultVisible: true, defaultExport: true, defaultWidth: 180 },
  { key: 'action', defaultVisible: true, defaultExport: true, defaultWidth: 200, minWidth: 120 },
  { key: 'hash', defaultVisible: false, defaultExport: true, defaultWidth: 160 },
]

/** A list with a pinned name column and a pinned actions column (no export). */
const PINNED: ColumnDef[] = [
  { key: 'name', defaultVisible: true, defaultWidth: 160, pin: 'start' },
  { key: 'a', defaultVisible: true, defaultWidth: 100 },
  { key: 'b', defaultVisible: false, defaultWidth: 100 },
  { key: 'actions', defaultVisible: true, defaultWidth: 120, pin: 'end' },
]

describe('pinned columns', () => {
  it('stay at their ends and shown, whatever is stored', () => {
    const resolved = resolveLayout(PINNED, {
      columns: [
        { key: 'actions', visible: false, export: null },
        { key: 'b', visible: true, export: null },
        { key: 'name', visible: false, export: null },
        { key: 'a', visible: true, export: null },
      ],
      widths: { name: 240 },
    })
    expect(resolved.map((c) => [c.key, c.visible, c.width, c.pin])).toEqual([
      ['name', true, 240, 'start'],
      ['b', true, 100, undefined],
      ['a', true, 100, undefined],
      ['actions', true, 120, 'end'],
    ])
  })

  it('put a pinned definition at its end even when listed elsewhere', () => {
    const defs: ColumnDef[] = [
      { key: 'actions', defaultVisible: true, defaultWidth: 120, pin: 'end' },
      { key: 'a', defaultVisible: true, defaultWidth: 100 },
    ]
    expect(defaultLayout(defs).map((c) => c.key)).toEqual(['a', 'actions'])
  })

  it('cannot be hidden', () => {
    const columns = defaultLayout(PINNED)
    expect(canSwitchOff(columns, 'name', 'visible')).toBe(false)
    expect(canSwitchOff(columns, 'actions', 'visible')).toBe(false)
    expect(canSwitchOff(columns, 'a', 'visible')).toBe(true)
  })

  it('normalize undoes a move past them', () => {
    const moved = moveItem(defaultLayout(PINNED), 2, 0)
    expect(moved.map((c) => c.key)).toEqual(['b', 'name', 'a', 'actions'])
    expect(normalize(moved).map((c) => c.key)).toEqual(['name', 'b', 'a', 'actions'])
  })
})

describe('resolveLayout', () => {
  it('uses the definitions when nothing is stored', () => {
    expect(resolveLayout(DEFS, null)).toEqual(defaultLayout(DEFS))
    expect(defaultLayout(DEFS).map((c) => [c.key, c.visible, c.export, c.width])).toEqual([
      ['ts', true, true, 180],
      ['action', true, true, 200],
      ['hash', false, true, 160],
    ])
  })

  it('puts columns added later after the one they follow in the definitions (M5 WP-4l)', () => {
    const def = (key: string, pin?: ColumnDef['pin']): ColumnDef => ({
      key,
      defaultVisible: true,
      defaultWidth: 100,
      ...(pin ? { pin } : {}),
    })
    const stored = {
      columns: ['name', 'check', 'certificate', 'actions'].map((key) => ({
        key,
        visible: key !== 'check',
        export: null,
      })),
      widths: { certificate: 260 },
    }
    const defs = [
      def('name', 'start'),
      def('address'),
      def('sni'),
      def('certificate'),
      def('check'),
      def('last'),
      def('actions', 'end'),
    ]
    const resolved = resolveLayout(defs, stored)
    // The moved, hidden and resized columns stay as they were.
    expect(resolved.map((c) => [c.key, c.visible, c.width])).toEqual([
      ['name', true, 100],
      ['address', true, 100],
      ['sni', true, 100],
      ['check', false, 100],
      ['last', true, 100],
      ['certificate', true, 260],
      ['actions', true, 100],
    ])
    // A new first column goes to the start.
    expect(resolveLayout([def('id'), def('certificate')], stored).map((c) => c.key)).toEqual([
      'id',
      'certificate',
    ])
  })

  it('keeps the stored order and visibility, drops unknown columns and adds new ones', () => {
    const resolved = resolveLayout(DEFS, {
      columns: [
        { key: 'hash', visible: true, export: false },
        { key: 'gone', visible: true, export: true },
        { key: 'ts', visible: false, export: true },
      ],
      widths: { hash: 300, gone: 99 },
    })
    expect(resolved).toEqual([
      { key: 'hash', visible: true, export: false, width: 300 },
      { key: 'ts', visible: false, export: true, width: 180 },
      { key: 'action', visible: true, export: true, width: 200 },
    ])
  })

  it('clamps stored widths and ignores duplicate keys', () => {
    const resolved = resolveLayout(DEFS, {
      columns: [
        { key: 'action', visible: true, export: true },
        { key: 'action', visible: false, export: false },
      ],
      widths: { action: 10, ts: 99999 },
    })
    expect(resolved.filter((c) => c.key === 'action')).toEqual([
      { key: 'action', visible: true, export: true, width: 120 },
    ])
    expect(resolved.find((c) => c.key === 'ts')?.width).toBe(MAX_COLUMN_WIDTH)
  })

  it('has no export flag for lists without an export', () => {
    const defs: ColumnDef[] = [{ key: 'name', defaultVisible: true, defaultWidth: 200 }]
    const stored = { columns: [{ key: 'name', visible: true, export: true }], widths: {} }
    expect(resolveLayout(defs, stored)).toEqual([
      { key: 'name', visible: true, export: null, width: 200 },
    ])
  })
})

describe('toStored / isDefaultLayout', () => {
  it('stores every column and only the changed widths', () => {
    const columns = moveKeyTo(defaultLayout(DEFS), 'hash', 'ts').map((c) =>
      c.key === 'action' ? { ...c, width: 260 } : c,
    )
    expect(toStored(DEFS, columns)).toEqual({
      columns: [
        { key: 'hash', visible: false, export: true },
        { key: 'ts', visible: true, export: true },
        { key: 'action', visible: true, export: true },
      ],
      widths: { action: 260 },
    })
    expect(resolveLayout(DEFS, toStored(DEFS, columns))).toEqual(columns)
    expect(isDefaultLayout(DEFS, columns)).toBe(false)
    expect(isDefaultLayout(DEFS, defaultLayout(DEFS))).toBe(true)
  })
})

describe('moving', () => {
  it('moves items and clamps the target', () => {
    expect(moveItem(['a', 'b', 'c'], 0, 2)).toEqual(['b', 'c', 'a'])
    expect(moveItem(['a', 'b', 'c'], 2, 0)).toEqual(['c', 'a', 'b'])
    expect(moveItem(['a', 'b', 'c'], 1, -5)).toEqual(['b', 'a', 'c'])
    expect(moveItem(['a', 'b', 'c'], 1, 99)).toEqual(['a', 'c', 'b'])
    expect(moveItem(['a', 'b', 'c'], 7, 0)).toEqual(['a', 'b', 'c'])
  })

  it('moves a column to the position of another', () => {
    const keys = (cols: ReturnType<typeof defaultLayout>) => cols.map((c) => c.key)
    expect(keys(moveKeyTo(defaultLayout(DEFS), 'ts', 'hash'))).toEqual(['action', 'hash', 'ts'])
    expect(keys(moveKeyTo(defaultLayout(DEFS), 'hash', 'action'))).toEqual([
      'ts',
      'hash',
      'action',
    ])
    expect(keys(moveKeyTo(defaultLayout(DEFS), 'nope', 'ts'))).toEqual(['ts', 'action', 'hash'])
  })
})

describe('exports and guards', () => {
  it('lists export columns in display order', () => {
    const columns = moveKeyTo(defaultLayout(DEFS), 'hash', 'ts').map((c) =>
      c.key === 'action' ? { ...c, export: false } : c,
    )
    expect(exportKeys(columns)).toEqual(['hash', 'ts'])
  })

  it('keeps at least one visible and one exported column', () => {
    const columns = defaultLayout(DEFS).map((c) => ({ ...c, visible: c.key === 'ts' }))
    expect(canSwitchOff(columns, 'ts', 'visible')).toBe(false)
    expect(canSwitchOff(columns, 'action', 'visible')).toBe(true)
    expect(canSwitchOff(columns, 'ts', 'export')).toBe(true)
  })

  it('never moves a pinned column, nor onto its place', () => {
    const columns = defaultLayout(PINNED)
    expect(canMove(columns, 'name', 1)).toBe(false)
    expect(canMove(columns, 'actions', -1)).toBe(false)
    expect(canMove(columns, 'a', -1)).toBe(false)
    expect(canMove(columns, 'a', 1)).toBe(true)
    expect(canMove(columns, 'b', 1)).toBe(false)
    expect(canMove(columns, 'b', -1)).toBe(true)
  })

  it('clamps widths to the column minimum', () => {
    const def = DEFS[1]
    expect(clampWidth(10, def)).toBe(120)
    expect(clampWidth(Number.NaN, def)).toBe(200)
    expect(clampWidth(10, { key: 'x', defaultVisible: true, defaultWidth: 100, minWidth: 5 })).toBe(
      MIN_COLUMN_WIDTH,
    )
  })
})
