/**
 * Column settings for a list, stored in the account preferences under `tableKey`.
 *
 * Produces the Naive UI columns (visible ones, in order, at their widths) with a header that
 * can be dragged onto another header to reorder, and a resize handle on its right edge (drag
 * to resize, double-click to restore the default width, ArrowLeft / ArrowRight when
 * focused). The settings panel (TableColumnSettings.vue) uses the same controller.
 *
 * Naive UI's built-in `resizable` is not used: it keeps dragged widths in internal state, so
 * restoring a default width from outside would not take effect.
 */

import type { DataTableColumn } from 'naive-ui'
import { computed, h, ref, type ComputedRef, type VNodeChild } from 'vue'
import { useI18n } from 'vue-i18n'

import { usePreferencesStore } from '@/stores/preferences'

import {
  canMove,
  canSwitchOff,
  clampWidth,
  exportKeys,
  isDefaultLayout,
  minWidthOf,
  moveItem,
  moveKeyTo,
  normalize,
  resolveLayout,
  toStored,
  type ColumnDef,
  type ResolvedColumn,
} from './layout'

export interface TableColumnDef<T> extends ColumnDef {
  title: string
  render?: (row: T) => VNodeChild
  /** Truncate with a tooltip holding the full value. */
  ellipsis?: boolean
  /** Extra cell class, e.g. `crx-nowrap` or `crx-num`. */
  className?: string
  align?: 'left' | 'center' | 'right'
}

export type ColumnField = 'visible' | 'export'

export interface TableColumnsController {
  /** Preferences key of the list; also rendered as the table's `data-table-key`. */
  tableKey: string
  /** Every column in order, with its settings. */
  columns: ComputedRef<ResolvedColumn[]>
  titles: ComputedRef<Record<string, string>>
  hasExport: ComputedRef<boolean>
  isDefault: ComputedRef<boolean>
  exportKeys: ComputedRef<string[]>
  canSwitchOff: (key: string, field: ColumnField) => boolean
  /** False for pinned columns, and for moves onto a pinned column's place. */
  canMove: (key: string, delta: number) => boolean
  set: (key: string, field: ColumnField, value: boolean) => void
  /** Move by `delta` positions (keyboard / buttons). */
  move: (key: string, delta: number) => void
  /** Move to where `targetKey` is (drag and drop). */
  moveTo: (key: string, targetKey: string) => void
  reset: () => void
}

const RESIZE_KEY_STEP = 16
const DRAG_TYPE = 'text/plain'

export function useTableColumns<T>(
  tableKey: string,
  defs: () => TableColumnDef<T>[],
  onSaveError: (error: unknown) => void = () => undefined,
): TableColumnsController & {
  tableColumns: ComputedRef<DataTableColumn<T>[]>
  scrollX: ComputedRef<number>
} {
  const { t } = useI18n()
  const prefs = usePreferencesStore()

  const defMap = computed(() => new Map(defs().map((d) => [d.key, d])))
  const columns = computed(() => resolveLayout(defs(), prefs.tableLayout(tableKey)))
  // Widths while a resize drag is in progress; stored only when the drag ends.
  const liveWidths = ref<Record<string, number>>({})
  const dragKey = ref<string | null>(null)
  const dropKey = ref<string | null>(null)

  function commit(edited: ResolvedColumn[]): void {
    const all = defs()
    const next = normalize(edited)
    const layout = isDefaultLayout(all, next) ? null : toStored(all, next)
    prefs.setTableLayout(tableKey, layout).catch(onSaveError)
  }

  function update(key: string, change: Partial<ResolvedColumn>): void {
    commit(columns.value.map((c) => (c.key === key ? { ...c, ...change } : c)))
  }

  function set(key: string, field: ColumnField, value: boolean): void {
    if (!value && !canSwitchOff(columns.value, key, field)) return
    update(key, { [field]: value })
  }

  function isPinned(key: string): boolean {
    return columns.value.some((c) => c.key === key && c.pin !== undefined)
  }

  function move(key: string, delta: number): void {
    const from = columns.value.findIndex((c) => c.key === key)
    if (from >= 0 && !isPinned(key)) commit(moveItem(columns.value, from, from + delta))
  }

  function moveTo(key: string, targetKey: string): void {
    if (key !== targetKey && !isPinned(key)) commit(moveKeyTo(columns.value, key, targetKey))
  }

  function setWidth(key: string, width: number): void {
    const def = defMap.value.get(key)
    if (def) update(key, { width: clampWidth(width, def) })
  }

  function resetWidth(key: string): void {
    const def = defMap.value.get(key)
    if (def) update(key, { width: def.defaultWidth })
  }

  function reset(): void {
    liveWidths.value = {}
    prefs.setTableLayout(tableKey, null).catch(onSaveError)
  }

  function widthOf(column: ResolvedColumn): number {
    return liveWidths.value[column.key] ?? column.width
  }

  // --- resize handle -------------------------------------------------------------------

  function startResize(event: PointerEvent, def: TableColumnDef<T>): void {
    if (event.button !== 0) return
    event.preventDefault()
    event.stopPropagation()
    const handle = event.currentTarget as HTMLElement
    const cell = handle.closest('th')
    const current = columns.value.find((c) => c.key === def.key)
    const startWidth = cell?.getBoundingClientRect().width ?? current?.width ?? def.defaultWidth
    const startX = event.clientX
    handle.setPointerCapture(event.pointerId)

    const onMove = (e: PointerEvent) => {
      liveWidths.value = {
        ...liveWidths.value,
        [def.key]: clampWidth(startWidth + e.clientX - startX, def),
      }
    }
    const onUp = () => {
      handle.removeEventListener('pointermove', onMove)
      handle.removeEventListener('pointerup', onUp)
      handle.removeEventListener('pointercancel', onUp)
      const width = liveWidths.value[def.key]
      const rest = { ...liveWidths.value }
      delete rest[def.key]
      liveWidths.value = rest
      if (width !== undefined) setWidth(def.key, width)
    }
    handle.addEventListener('pointermove', onMove)
    handle.addEventListener('pointerup', onUp)
    handle.addEventListener('pointercancel', onUp)
  }

  function onResizeKey(event: KeyboardEvent, column: ResolvedColumn): void {
    const steps: Record<string, number> = {
      ArrowRight: RESIZE_KEY_STEP,
      ArrowLeft: -RESIZE_KEY_STEP,
    }
    const step = steps[event.key]
    if (step === undefined) return
    event.preventDefault()
    event.stopPropagation()
    setWidth(column.key, column.width + step)
  }

  // --- header drag and drop --------------------------------------------------------------

  function resizeHandle(def: TableColumnDef<T>, column: ResolvedColumn): VNodeChild {
    return h('span', {
      class: 'crx-col-resize',
      role: 'separator',
      'aria-orientation': 'vertical',
      'aria-label': t('tableColumns.resize', { column: def.title }),
      'aria-valuenow': column.width,
      title: t('tableColumns.resizeHint'),
      tabindex: 0,
      draggable: false,
      onPointerdown: (e: PointerEvent) => startResize(e, def),
      onDblclick: (e: MouseEvent) => {
        e.stopPropagation()
        resetWidth(def.key)
      },
      onKeydown: (e: KeyboardEvent) => onResizeKey(e, column),
      onClick: (e: MouseEvent) => e.stopPropagation(),
      onDragstart: (e: DragEvent) => {
        e.preventDefault()
        e.stopPropagation()
      },
    })
  }

  function header(def: TableColumnDef<T>, column: ResolvedColumn): VNodeChild {
    const label = h('span', { class: 'crx-th__label' }, def.title)
    // Pinned: neither dragged nor a drop target; the width still adjusts.
    if (column.pin) {
      return h('div', { class: 'crx-th crx-th--pinned' }, [label, resizeHandle(def, column)])
    }
    return h(
      'div',
      {
        class: ['crx-th', dropKey.value === def.key && 'crx-th--drop'],
        draggable: true,
        title: t('tableColumns.dragHeader'),
        onDragstart: (e: DragEvent) => {
          dragKey.value = def.key
          e.dataTransfer?.setData(DRAG_TYPE, def.key)
          if (e.dataTransfer) e.dataTransfer.effectAllowed = 'move'
        },
        onDragover: (e: DragEvent) => {
          if (dragKey.value === null || dragKey.value === def.key) return
          e.preventDefault()
          if (e.dataTransfer) e.dataTransfer.dropEffect = 'move'
          dropKey.value = def.key
        },
        onDragleave: () => {
          if (dropKey.value === def.key) dropKey.value = null
        },
        onDrop: (e: DragEvent) => {
          e.preventDefault()
          if (dragKey.value !== null) moveTo(dragKey.value, def.key)
          dragKey.value = null
          dropKey.value = null
        },
        onDragend: () => {
          dragKey.value = null
          dropKey.value = null
        },
      },
      [label, resizeHandle(def, column)],
    )
  }

  const tableColumns = computed<DataTableColumn<T>[]>(() =>
    columns.value
      .filter((c) => c.visible)
      .flatMap((column) => {
        const def = defMap.value.get(column.key)
        if (!def) return []
        const out: DataTableColumn<T> = {
          key: def.key,
          width: widthOf(column),
          minWidth: minWidthOf(def),
          className: def.className ? `crx-col ${def.className}` : 'crx-col',
          align: def.align,
          title: () => header(def, column),
          ellipsis: def.ellipsis ? { tooltip: true } : undefined,
          render: def.render,
        }
        if (column.pin) out.fixed = column.pin === 'start' ? 'left' : 'right'
        return [out]
      }),
  )

  const scrollX = computed(() =>
    columns.value.filter((c) => c.visible).reduce((sum, c) => sum + widthOf(c), 0),
  )

  return {
    tableKey,
    columns,
    titles: computed(() => Object.fromEntries(defs().map((d) => [d.key, d.title]))),
    hasExport: computed(() => defs().some((d) => d.defaultExport !== undefined)),
    isDefault: computed(() => isDefaultLayout(defs(), columns.value)),
    exportKeys: computed(() => exportKeys(columns.value)),
    canSwitchOff: (key, field) => canSwitchOff(columns.value, key, field),
    canMove: (key, delta) => canMove(columns.value, key, delta),
    set,
    move,
    moveTo,
    reset,
    tableColumns,
    scrollX,
  }
}
