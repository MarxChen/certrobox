import { h, type VNode } from 'vue'

const CUT = { overflow: 'hidden', textOverflow: 'ellipsis', whiteSpace: 'nowrap' } as const
const BOLD = { ...CUT, fontWeight: '600' } as const

const line = (value: string, bold: boolean): VNode =>
  h('div', { title: value, style: bold ? BOLD : CUT }, value)

/** Several values in one table cell, one per line, each cut to the column's width with the whole
 * value as its tooltip. Cells of one row with as many lines read as sub-rows. Null for none. */
export function cellLines(values: readonly string[]): VNode[] | null {
  return values.length === 0 ? null : values.map((value) => line(value, false))
}

/** A kind and, below it in bold, the names to tell at a glance (the owner's wish of 2026-12-31,
 * M5 WP-4s): "Client SSL" and its profile's name. */
export function namedLines([kind, ...names]: readonly string[]): VNode[] {
  return [...(cellLines(kind === undefined ? [] : [kind]) ?? []), ...boldLines(names)]
}

export function boldLines(names: readonly string[]): VNode[] {
  return names.map((name) => line(name, true))
}
