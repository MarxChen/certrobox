import { h, type VNode } from 'vue'

const CUT = { overflow: 'hidden', textOverflow: 'ellipsis', whiteSpace: 'nowrap' } as const

/** Several values in one table cell, one per line, each cut to the column's width with the whole
 * value as its tooltip. Cells of one row with as many lines read as sub-rows. Null for none. */
export function cellLines(values: readonly string[]): VNode[] | null {
  if (values.length === 0) return null
  return values.map((value) => h('div', { title: value, style: CUT }, value))
}
