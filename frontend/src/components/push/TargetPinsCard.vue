<script setup lang="ts">
/**
 * The management certificate fingerprints a target's API connection accepts (M4-Q16).
 * The first one is pinned by a person: "read current" shows what the device presents now, to
 * compare with the device's own screen. Fingerprints can also be pasted. From then on a job that
 * finds another certificate pins it by itself (M5 WP-4t): the card says so until a person
 * confirms, and says when jobs may not, because the management address changed.
 * A push updates the pins itself (new on success, old kept on rollback).
 * Each pin shows the subject, issuer and expiry the console learned from a read or a push, or
 * found in the certificate library (M5 WP-2c); a pin typed by hand stays blank until read again.
 */
import {
  NAlert,
  NButton,
  NCard,
  NDataTable,
  NDescriptions,
  NDescriptionsItem,
  NForm,
  NFormItem,
  NInput,
  NModal,
  NSpace,
  NText,
  useMessage,
} from 'naive-ui'
import { computed, h, ref, type VNodeChild } from 'vue'
import { useI18n } from 'vue-i18n'

import { ApiError } from '@/api/client'
import { PINS_MAX, targetsApi, type PinsFetchResult, type Target } from '@/api/targets'
import ActionButton from '@/components/ActionButton.vue'
import CardHeader from '@/components/CardHeader.vue'
import StatusBadge from '@/components/StatusBadge.vue'
import TableColumnSettings from '@/components/table-columns/TableColumnSettings.vue'
import {
  useTableColumns,
  type TableColumnDef,
} from '@/components/table-columns/useTableColumns'
import { tableButton } from '@/components/tableButton'
import { EXPIRY_BADGE, colonHex } from '@/composables/certificateList'
import {
  normalizeFingerprint,
  pinExpiryWarning,
  pinRows,
  withPin,
  withoutPin,
  type PinRow,
} from '@/composables/targets'
import { useApiError } from '@/composables/useApiError'
import { useConfirmDialog } from '@/composables/useConfirmDialog'
import { useLabels } from '@/composables/useLabels'

const props = defineProps<{ target: Target; canManage: boolean }>()
const emit = defineEmits<{ updated: [target: Target] }>()

const i18n = useI18n()
const { t } = i18n
const te = (key: string) => i18n.te(key)
const message = useMessage()
const confirm = useConfirmDialog()
const describe = useApiError()
const labels = useLabels()

const rows = computed<PinRow[]>(() => pinRows(props.target))

// Blank names: the pin was typed by hand or set before WP-2c and not read again (P-c).
const unknownCell = (): VNodeChild =>
  h(NText, { depth: 3 }, () => t('targets.pins.unknown'))

function nameCell(value: string | null): VNodeChild {
  return value === null ? unknownCell() : value
}

function expiryCell(row: PinRow): VNodeChild {
  if (row.not_after === null) return unknownCell()
  const warning = pinExpiryWarning(row)
  if (warning === null) return labels.date(row.not_after)
  return h(NSpace, { size: 'small', wrap: false, align: 'center' }, () => [
    labels.date(row.not_after as string),
    h(StatusBadge, { status: EXPIRY_BADGE[warning], label: t(`certs.status.${warning}`) }),
  ])
}
const locked = computed(() => props.target.locked_at !== null)
/** What a person should look at (M5 WP-4t); setting the pins, even the same ones, ends it. */
const notice = computed(() => {
  if (props.target.tls_pins_hold) return t('targets.pins.onHold')
  const at = props.target.tls_pins_auto_at
  return at ? t('targets.pins.autoUpdated', { time: labels.dateTime(at) }) : null
})

async function save(pins: string[]): Promise<boolean> {
  try {
    emit('updated', await targetsApi.setPins(props.target.id, pins))
    message.success(t('common.saved'))
    return true
  } catch (e) {
    message.error(describe(e))
    return false
  }
}

function remove(row: PinRow): void {
  const last = props.target.tls_pins.length === 1
  confirm({
    danger: true,
    title: t('targets.pins.removeTitle'),
    content: last ? t('targets.pins.removeLast') : t('targets.pins.removeConfirm'),
    positiveText: t('common.delete'),
    negativeText: t('common.cancel'),
    onPositiveClick: async () => {
      await save(withoutPin(props.target.tls_pins, row.fingerprint))
    },
  })
}

// --- read what the device presents now ------------------------------------------------------

const showFetch = ref(false)
const fetching = ref(false)
const fetched = ref<PinsFetchResult | null>(null)
const fetchError = ref<string | null>(null)

async function fetchCurrent(): Promise<void> {
  showFetch.value = true
  fetching.value = true
  fetched.value = null
  fetchError.value = null
  try {
    fetched.value = await targetsApi.fetchPins(props.target.id)
  } catch (e) {
    // The worker's answers (503) read differently here than for a download.
    fetchError.value =
      e instanceof ApiError && te(`targets.pins.results.${e.code}`)
        ? t(`targets.pins.results.${e.code}`)
        : describe(e)
  } finally {
    fetching.value = false
  }
}

async function pin(fingerprint: string): Promise<void> {
  if (await save(withPin(props.target.tls_pins, fingerprint, PINS_MAX))) showFetch.value = false
}

const resultLabel = (code: string) =>
  te(`targets.pins.results.${code}`) ? t(`targets.pins.results.${code}`) : code

const pinned = (fingerprint: string | null) =>
  fingerprint !== null && props.target.tls_pins.includes(fingerprint)

// --- paste one -------------------------------------------------------------------------------

const showAdd = ref(false)
const pasted = ref('')
const addTried = ref(false)
const normalized = computed(() => normalizeFingerprint(pasted.value))

function openAdd(): void {
  pasted.value = ''
  addTried.value = false
  showAdd.value = true
}

async function add(): Promise<void> {
  addTried.value = true
  const value = normalized.value
  if (value === null) return
  if (await save(withPin(props.target.tls_pins, value, PINS_MAX))) showAdd.value = false
}

const columns = (): TableColumnDef<PinRow>[] => [
  {
    key: 'fingerprint',
    title: t('targets.pins.fingerprint'),
    defaultVisible: true,
    // Wraps onto two lines, so the names fit beside it (M5 WP-2c).
    defaultWidth: 380,
    pin: 'start',
    className: 'mono',
    render: (row) => colonHex(row.fingerprint),
  },
  {
    key: 'subject',
    title: t('targets.pins.subject'),
    defaultVisible: true,
    defaultWidth: 260,
    ellipsis: true,
    render: (row) => nameCell(row.subject),
  },
  {
    key: 'issuer',
    title: t('targets.pins.issuer'),
    defaultVisible: true,
    defaultWidth: 260,
    ellipsis: true,
    render: (row) => nameCell(row.issuer),
  },
  {
    key: 'not_after',
    title: t('targets.pins.notAfter'),
    defaultVisible: true,
    defaultWidth: 180,
    className: 'crx-nowrap',
    render: expiryCell,
  },
  {
    key: 'actions',
    title: t('common.actions'),
    defaultVisible: true,
    defaultWidth: 90,
    pin: 'end',
    className: 'crx-nowrap',
    render: (row) =>
      props.canManage
        ? h(NSpace, { size: 4, wrap: false }, () => [
            tableButton(t('common.delete'), () => remove(row), {
              danger: true,
              ariaLabel: t('targets.pins.removeLabel', { fingerprint: colonHex(row.fingerprint) }),
            }),
          ])
        : null,
  },
]

const columnsCtl = useTableColumns<PinRow>('target_pins', columns, (e) =>
  message.error(t('preferences.saveFailed', { error: describe(e) })),
)
</script>

<template>
  <n-card>
    <template #header>
      <card-header :title="t('targets.pins.title')">
        <template v-if="canManage">
          <action-button
            :disabled="locked"
            @click="fetchCurrent"
          >
            {{ t('targets.pins.fetch') }}
          </action-button>
          <action-button @click="openAdd">
            {{ t('targets.pins.add') }}
          </action-button>
        </template>
      </card-header>
    </template>
    <n-text
      depth="3"
      class="crx-help intro"
    >
      {{ t('targets.pins.intro', { max: PINS_MAX }) }}
    </n-text>
    <n-alert
      v-if="target.tls_pins.length === 0"
      type="warning"
      :show-icon="false"
      class="gap"
    >
      {{ t('targets.pins.none') }}
    </n-alert>
    <n-alert
      v-else-if="notice"
      type="warning"
      :show-icon="false"
      class="gap"
    >
      <p class="notice">
        {{ notice }}
      </p>
      <action-button
        v-if="canManage"
        @click="save(target.tls_pins)"
      >
        {{ t('targets.pins.confirmCurrent') }}
      </action-button>
    </n-alert>
    <div class="crx-table-tools">
      <table-column-settings :controller="columnsCtl" />
    </div>
    <n-data-table
      size="small"
      :single-line="true"
      :columns="columnsCtl.tableColumns.value"
      :data="rows"
      :row-key="(row: PinRow) => row.fingerprint"
      :scroll-x="columnsCtl.scrollX.value"
      table-layout="fixed"
      :data-table-key="columnsCtl.tableKey"
    >
      <template #empty>
        {{ t('targets.pins.empty') }}
      </template>
    </n-data-table>
  </n-card>

  <n-modal
    v-model:show="showFetch"
    preset="card"
    :title="t('targets.pins.fetchTitle')"
    class="form-modal"
    :style="{ width: 'min(720px, calc(100vw - 32px))' }"
  >
    <n-text
      depth="3"
      class="crx-help intro"
    >
      {{ t('targets.pins.compare') }}
    </n-text>
    <n-alert
      v-if="fetching"
      type="info"
      :show-icon="false"
      class="gap"
    >
      {{ t('targets.pins.fetching') }}
    </n-alert>
    <n-alert
      v-if="fetchError"
      type="error"
      :show-icon="false"
      class="gap"
    >
      {{ fetchError }}
    </n-alert>
    <template v-if="fetched">
      <n-alert
        v-if="fetched.error"
        type="error"
        :show-icon="false"
        class="gap"
      >
        {{ t('targets.pins.fetchFailed', { reason: resultLabel(fetched.error) }) }}
      </n-alert>
      <n-card
        v-for="address in fetched.addresses"
        :key="address.ip"
        size="small"
        embedded
        class="gap"
        :title="`${fetched.host}:${fetched.port} (${address.ip})`"
      >
        <n-descriptions
          :column="1"
          label-placement="left"
          size="small"
        >
          <n-descriptions-item :label="t('targets.pins.result')">
            {{ resultLabel(address.result) }}
          </n-descriptions-item>
          <n-descriptions-item
            v-if="address.fingerprint"
            :label="t('targets.pins.fingerprint')"
          >
            <span class="mono">{{ colonHex(address.fingerprint) }}</span>
          </n-descriptions-item>
          <n-descriptions-item
            v-if="address.subject"
            :label="t('targets.pins.subject')"
          >
            {{ address.subject }}
          </n-descriptions-item>
          <n-descriptions-item
            v-if="address.issuer"
            :label="t('targets.pins.issuer')"
          >
            {{ address.issuer }}
          </n-descriptions-item>
          <n-descriptions-item
            v-if="address.not_after"
            :label="t('targets.pins.notAfter')"
          >
            {{ labels.date(address.not_after) }}
          </n-descriptions-item>
        </n-descriptions>
        <template
          v-if="address.fingerprint"
          #header-extra
        >
          <n-text
            v-if="pinned(address.fingerprint)"
            depth="3"
          >
            {{ t('targets.pins.alreadyPinned') }}
          </n-text>
          <action-button
            v-else
            @click="pin(address.fingerprint)"
          >
            {{ t('targets.pins.pinThis') }}
          </action-button>
        </template>
      </n-card>
    </template>
    <n-space justify="end">
      <action-button @click="showFetch = false">
        {{ t('common.close') }}
      </action-button>
    </n-space>
  </n-modal>

  <n-modal
    v-model:show="showAdd"
    preset="card"
    :title="t('targets.pins.addTitle')"
    class="form-modal"
  >
    <n-form @submit.prevent="add">
      <n-form-item
        :label="t('targets.pins.fingerprint')"
        :feedback="addTried && normalized === null ? t('targets.pins.invalid') : t('targets.pins.addHint')"
        :validation-status="addTried && normalized === null ? 'error' : undefined"
      >
        <n-input
          v-model:value="pasted"
          :maxlength="200"
          :input-props="{ spellcheck: false }"
        />
      </n-form-item>
      <n-space justify="end">
        <action-button @click="showAdd = false">
          {{ t('common.cancel') }}
        </action-button>
        <n-button
          type="primary"
          attr-type="submit"
          :disabled="!pasted.trim()"
        >
          {{ t('targets.pins.pin') }}
        </n-button>
      </n-space>
    </n-form>
  </n-modal>
</template>

<style scoped>
.intro {
  display: block;
  margin-bottom: var(--space-3);
}

.gap {
  margin-bottom: var(--space-3);
}

.notice {
  margin: 0 0 var(--space-2);
}

.mono,
:deep(.mono) {
  font-family: var(--font-mono, monospace);
  word-break: break-all;
}
</style>
