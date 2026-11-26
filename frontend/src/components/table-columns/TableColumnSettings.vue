<script setup lang="ts">
/**
 * Column settings panel: show / export each column, reorder by dragging the handle or with
 * the up / down buttons (keyboard), and restore the defaults. Shared by every list.
 */
import { ArrowDown, ArrowUp, Columns, GripVertical } from '@vicons/tabler'
import { NAlert, NButton, NCheckbox, NIcon, NPopover, NText } from 'naive-ui'
import { ref } from 'vue'
import { useI18n } from 'vue-i18n'

import type { TableColumnsController } from './useTableColumns'

const props = withDefaults(
  defineProps<{
    controller: TableColumnsController
    /** Shown above the list, e.g. when the export can no longer be verified offline. */
    warnings?: string[]
  }>(),
  { warnings: () => [] },
)

const { t } = useI18n()

const dragging = ref<string | null>(null)
const over = ref<string | null>(null)

function onDragStart(event: DragEvent, key: string): void {
  dragging.value = key
  event.dataTransfer?.setData('text/plain', key)
  if (event.dataTransfer) event.dataTransfer.effectAllowed = 'move'
}

function onDragOver(event: DragEvent, key: string): void {
  if (dragging.value === null || dragging.value === key) return
  event.preventDefault()
  over.value = key
}

function onDrop(event: DragEvent, key: string): void {
  event.preventDefault()
  if (dragging.value !== null) props.controller.moveTo(dragging.value, key)
  dragging.value = null
  over.value = null
}

function onDragEnd(): void {
  dragging.value = null
  over.value = null
}
</script>

<template>
  <n-popover
    trigger="click"
    placement="bottom-end"
    :show-arrow="false"
    class="crx-column-settings"
  >
    <template #trigger>
      <n-button :aria-label="t('tableColumns.open')">
        <template #icon>
          <n-icon><columns /></n-icon>
        </template>
        {{ t('tableColumns.open') }}
      </n-button>
    </template>

    <div class="panel">
      <n-text
        depth="3"
        class="crx-help"
      >
        {{ t('tableColumns.hint') }}
      </n-text>
      <n-alert
        v-for="warning in props.warnings"
        :key="warning"
        type="warning"
        :show-icon="false"
        class="warning"
      >
        {{ warning }}
      </n-alert>

      <div
        class="row head"
        aria-hidden="true"
      >
        <span />
        <span>{{ t('tableColumns.column') }}</span>
        <span>{{ t('tableColumns.table') }}</span>
        <span v-if="controller.hasExport.value">{{ t('tableColumns.export') }}</span>
        <span />
      </div>
      <ol
        class="list"
        :aria-label="t('tableColumns.title')"
      >
        <li
          v-for="(column, index) in controller.columns.value"
          :key="column.key"
          class="row"
          :class="{ over: over === column.key, dragging: dragging === column.key }"
          @dragover="onDragOver($event, column.key)"
          @dragleave="over === column.key && (over = null)"
          @drop="onDrop($event, column.key)"
        >
          <span
            class="grip"
            draggable="true"
            :title="t('tableColumns.dragHandle')"
            @dragstart="onDragStart($event, column.key)"
            @dragend="onDragEnd"
          >
            <n-icon size="16"><grip-vertical /></n-icon>
          </span>
          <span class="label">{{ controller.titles.value[column.key] ?? column.key }}</span>
          <n-checkbox
            :checked="column.visible"
            :disabled="column.visible && !controller.canSwitchOff(column.key, 'visible')"
            :aria-label="t('tableColumns.showInTable', { column: controller.titles.value[column.key] })"
            @update:checked="(v: boolean) => controller.set(column.key, 'visible', v)"
          />
          <n-checkbox
            v-if="controller.hasExport.value"
            :checked="column.export === true"
            :disabled="column.export === true && !controller.canSwitchOff(column.key, 'export')"
            :aria-label="t('tableColumns.includeInExport', { column: controller.titles.value[column.key] })"
            @update:checked="(v: boolean) => controller.set(column.key, 'export', v)"
          />
          <span class="moves">
            <n-button
              quaternary
              size="tiny"
              :disabled="index === 0"
              :aria-label="t('tableColumns.moveUp', { column: controller.titles.value[column.key] })"
              @click="controller.move(column.key, -1)"
            >
              <template #icon>
                <n-icon><arrow-up /></n-icon>
              </template>
            </n-button>
            <n-button
              quaternary
              size="tiny"
              :disabled="index === controller.columns.value.length - 1"
              :aria-label="t('tableColumns.moveDown', { column: controller.titles.value[column.key] })"
              @click="controller.move(column.key, 1)"
            >
              <template #icon>
                <n-icon><arrow-down /></n-icon>
              </template>
            </n-button>
          </span>
        </li>
      </ol>
      <n-button
        size="small"
        :disabled="controller.isDefault.value"
        @click="controller.reset()"
      >
        {{ t('tableColumns.reset') }}
      </n-button>
    </div>
  </n-popover>
</template>

<style scoped>
.panel {
  display: flex;
  flex-direction: column;
  gap: 8px;
  width: min(380px, calc(100vw - 32px));
  max-height: min(70vh, 560px);
  overflow-y: auto;
}

.warning {
  font-size: var(--type-label-size, 13px);
}

.list {
  margin: 0;
  padding: 0;
  list-style: none;
}

.row {
  display: grid;
  grid-template-columns: 20px 1fr 44px 44px 56px;
  align-items: center;
  gap: 4px;
  min-height: 30px;
  padding: 0 4px;
  border-radius: var(--radius-sm);
}

.row.head {
  font-size: 12px;
  color: var(--ink-muted);
}

.row.over {
  box-shadow: inset 0 2px 0 var(--accent);
}

.row.dragging {
  opacity: 0.5;
}

.grip {
  display: inline-flex;
  cursor: grab;
  color: var(--ink-muted);
}

.label {
  overflow: hidden;
  white-space: nowrap;
  text-overflow: ellipsis;
}

.moves {
  display: inline-flex;
  justify-content: flex-end;
}
</style>

<style>
/* Header cells of lists using useTableColumns. */
.n-data-table-th.crx-col {
  position: relative;
}

.crx-th {
  display: flex;
  align-items: center;
  min-width: 0;
  cursor: grab;
}

.crx-th__label {
  overflow: hidden;
  white-space: nowrap;
  text-overflow: ellipsis;
}

.crx-th--drop {
  box-shadow: inset 2px 0 0 var(--accent);
}

.crx-col-resize {
  position: absolute;
  top: 0;
  right: -4px;
  bottom: 0;
  z-index: 1;
  width: 8px;
  cursor: col-resize;
  touch-action: none;
}

.crx-col-resize::after {
  position: absolute;
  top: 25%;
  bottom: 25%;
  left: 3px;
  width: 2px;
  border-radius: 1px;
  content: '';
  background: transparent;
}

.crx-col-resize:hover::after,
.crx-col-resize:focus-visible::after {
  background: var(--accent);
}

.crx-col-resize:focus-visible {
  outline: none;
}
</style>
