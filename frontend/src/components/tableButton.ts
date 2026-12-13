import { h, type VNode } from 'vue'

import TableActionButton from './TableActionButton.vue'

export interface TableButtonOptions {
  /** Destructive action (delete, remove): `danger` instead of `ink` (DS v2 Button.md). */
  danger?: boolean
  /** Accessible name when the label alone is ambiguous in a list ("Copy" which row?). */
  ariaLabel?: string
}

/** An action button for a table row, in the shared style (see TableActionButton.vue). */
export function tableButton(
  label: string,
  onClick: () => void,
  options: TableButtonOptions = {},
): VNode {
  return h(
    TableActionButton,
    { danger: options.danger, 'aria-label': options.ariaLabel, onClick },
    () => label,
  )
}
