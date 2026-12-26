/**
 * Column layout of a list: order, table visibility, export visibility and widths.
 *
 * Pure functions, shared by every list that offers column settings. The stored layout (from
 * the account preferences) is always reconciled with the list's current column definitions:
 * unknown columns are dropped and columns added later come, with their defaults, after the
 * column they follow in the definitions (M5 WP-4l; at the end they were out of sight in a wide
 * list), so a stored layout never breaks a list after an upgrade.
 */

import type { TableLayout } from '@/api/auth'

export const MIN_COLUMN_WIDTH = 60
export const MAX_COLUMN_WIDTH = 2000

export interface ColumnDef {
  key: string
  defaultVisible: boolean
  /** Omit for lists without an export. */
  defaultExport?: boolean
  defaultWidth: number
  minWidth?: number
  /**
   * Fixed to the start (the name / account column) or the end (row actions): always shown,
   * never moved, and sticky while the table scrolls sideways. Its width can still change.
   */
  pin?: ColumnPin
}

export type ColumnPin = 'start' | 'end'

export interface ResolvedColumn {
  key: string
  visible: boolean
  /** null when the list has no export. */
  export: boolean | null
  width: number
  pin?: ColumnPin
}

function pinned(def: ColumnDef): { pin?: ColumnPin } {
  return def.pin ? { pin: def.pin } : {}
}

/**
 * Pinned columns back at their ends and shown; the others keep their relative order. Applied
 * to every layout, stored or edited, so no move or stored setting can displace them.
 */
export function normalize(columns: readonly ResolvedColumn[]): ResolvedColumn[] {
  const start: ResolvedColumn[] = []
  const middle: ResolvedColumn[] = []
  const end: ResolvedColumn[] = []
  for (const column of columns) {
    if (column.pin === 'start') start.push({ ...column, visible: true })
    else if (column.pin === 'end') end.push({ ...column, visible: true })
    else middle.push(column)
  }
  return [...start, ...middle, ...end]
}

export function minWidthOf(def: ColumnDef): number {
  return Math.max(def.minWidth ?? MIN_COLUMN_WIDTH, MIN_COLUMN_WIDTH)
}

export function clampWidth(width: number, def: ColumnDef): number {
  if (!Number.isFinite(width)) return def.defaultWidth
  return Math.round(Math.min(Math.max(width, minWidthOf(def)), MAX_COLUMN_WIDTH))
}

function exportDefault(def: ColumnDef): boolean | null {
  return def.defaultExport === undefined ? null : def.defaultExport
}

/** The defaults: definition order, default visibility and widths. */
export function defaultLayout(defs: readonly ColumnDef[]): ResolvedColumn[] {
  return normalize(
    defs.map((def) => ({
      key: def.key,
      visible: def.defaultVisible,
      export: exportDefault(def),
      width: def.defaultWidth,
      ...pinned(def),
    })),
  )
}

/** Stored layout merged onto the definitions. */
export function resolveLayout(
  defs: readonly ColumnDef[],
  stored: TableLayout | null | undefined,
): ResolvedColumn[] {
  if (!stored) return defaultLayout(defs)
  const byKey = new Map(defs.map((def) => [def.key, def]))
  const out: ResolvedColumn[] = []
  const seen = new Set<string>()
  const add = (
    def: ColumnDef,
    visible: boolean,
    exported: boolean | null | undefined,
    at = out.length,
  ) => {
    seen.add(def.key)
    const fallback = exportDefault(def)
    out.splice(at, 0, {
      key: def.key,
      visible,
      export: fallback === null ? null : (exported ?? fallback),
      width: clampWidth(stored.widths[def.key] ?? def.defaultWidth, def),
      ...pinned(def),
    })
  }
  for (const column of stored.columns) {
    const def = byKey.get(column.key)
    if (def && !seen.has(def.key)) add(def, column.visible, column.export)
  }
  defs.forEach((def, i) => {
    if (seen.has(def.key)) return
    // The one before it is always there: stored, or added in the step before.
    const before = out.findIndex((column) => column.key === defs[i - 1]?.key)
    add(def, def.defaultVisible, undefined, before + 1)
  })
  return normalize(out)
}

/** What to store: every column in order, and only the widths that differ from the default. */
export function toStored(
  defs: readonly ColumnDef[],
  columns: readonly ResolvedColumn[],
): TableLayout {
  const byKey = new Map(defs.map((def) => [def.key, def]))
  const widths: Record<string, number> = {}
  for (const column of columns) {
    const def = byKey.get(column.key)
    if (def && column.width !== def.defaultWidth) widths[column.key] = column.width
  }
  return {
    columns: columns.map((c) => ({ key: c.key, visible: c.visible, export: c.export })),
    widths,
  }
}

export function isDefaultLayout(
  defs: readonly ColumnDef[],
  columns: readonly ResolvedColumn[],
): boolean {
  const defaults = defaultLayout(defs)
  return (
    defaults.length === columns.length &&
    defaults.every((d, i) => {
      const c = columns[i]
      return (
        c !== undefined &&
        c.key === d.key &&
        c.visible === d.visible &&
        c.export === d.export &&
        c.width === d.width
      )
    })
  )
}

/** Move the item at `from` to index `to` (both clamped); returns a new array. */
export function moveItem<T>(items: readonly T[], from: number, to: number): T[] {
  const out = [...items]
  if (from < 0 || from >= out.length) return out
  const target = Math.min(Math.max(to, 0), out.length - 1)
  const [item] = out.splice(from, 1)
  if (item !== undefined) out.splice(target, 0, item)
  return out
}

/** Move column `key` to where column `targetKey` is. */
export function moveKeyTo(
  columns: readonly ResolvedColumn[],
  key: string,
  targetKey: string,
): ResolvedColumn[] {
  const from = columns.findIndex((c) => c.key === key)
  const to = columns.findIndex((c) => c.key === targetKey)
  if (from < 0 || to < 0) return [...columns]
  return moveItem(columns, from, to)
}

/** Export columns in display order. */
export function exportKeys(columns: readonly ResolvedColumn[]): string[] {
  return columns.filter((c) => c.export === true).map((c) => c.key)
}

/**
 * Whether `field` of `key` may be switched off: pinned columns always stay in the table, and
 * at least one column must stay visible in the table, and at least one in the export.
 */
export function canSwitchOff(
  columns: readonly ResolvedColumn[],
  key: string,
  field: 'visible' | 'export',
): boolean {
  if (field === 'visible' && columns.find((c) => c.key === key)?.pin) return false
  const on = columns.filter((c) => c[field] === true)
  return !(on.length === 1 && on[0]?.key === key)
}

/** Whether `key` can move by `delta` positions without crossing or moving a pinned column. */
export function canMove(columns: readonly ResolvedColumn[], key: string, delta: number): boolean {
  const from = columns.findIndex((c) => c.key === key)
  const to = from + delta
  const target = columns[to]
  return from >= 0 && delta !== 0 && !columns[from]?.pin && target !== undefined && !target.pin
}
