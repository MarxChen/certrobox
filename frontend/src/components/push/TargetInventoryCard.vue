<script setup lang="ts">
/**
 * What the device offers, as last read (M5 WP-2b, W2b-a): the server policies with the
 * certificate each uses, and the SNI entries with the server policies using each SNI
 * configuration (N3). For FortiGate (M5 WP-3) one table of VDOMs with the certificate their
 * SSL VPN and authentication settings use. For FortiADC (M5 WP-4) one table of certificate
 * group members with the virtual servers using each group, a group every VDOM shares listed
 * once (M5 WP-4i). Read-only; "Read from the device"
 * needs `target.manage` (the agent logs in with the target's credential; the API audits it).
 */
import { NAlert, NCard, NDataTable, NText, useMessage } from 'naive-ui'
import { computed, h, onMounted, ref, watch } from 'vue'
import { useI18n } from 'vue-i18n'

import { targetsApi, type ScopeOption, type Target, type TargetInventory } from '@/api/targets'
import ActionButton from '@/components/ActionButton.vue'
import CardHeader from '@/components/CardHeader.vue'
import StatusBadge from '@/components/StatusBadge.vue'
import TableColumnSettings from '@/components/table-columns/TableColumnSettings.vue'
import {
  useTableColumns,
  type TableColumnDef,
} from '@/components/table-columns/useTableColumns'
import {
  adomOf,
  certGroupRows,
  inventoryOptions,
  listsOtherAdoms,
  replacedGroup,
  scopeKey,
  vdomRows,
  type CertGroupRow,
  type VdomRow,
} from '@/composables/targets'
import { useApiError } from '@/composables/useApiError'
import { useInventoryReadError } from '@/composables/useInventoryReadError'
import { useLabels } from '@/composables/useLabels'

const props = defineProps<{
  target: Target
  canManage: boolean
  /** Changed by the page after it read the device itself (the delete dialog). */
  version?: number
}>()

const i18n = useI18n()
const { t } = i18n
const te = (key: string) => i18n.te(key)
const message = useMessage()
const describe = useApiError()
const describeRead = useInventoryReadError()
const labels = useLabels()

const data = ref<TargetInventory | null>(null)
const loading = ref(false)
const reading = ref(false)
const error = ref<string | null>(null)

/** FortiGate (M5 WP-3) lists its VDOMs, FortiADC (M5 WP-4) its certificate group members,
 * FortiWeb its server policies and SNI entries. */
const byVdom = computed(() => props.target.kind === 'fortigate')
const byGroup = computed(() => props.target.kind === 'fortiadc')
const title = computed(() => {
  if (byVdom.value) return t('bindings.inventory.titleVdom')
  return byGroup.value ? t('bindings.inventory.titleGroup') : t('bindings.inventory.title')
})
const intro = computed(() => {
  if (byVdom.value) return t('bindings.inventory.introVdom')
  return byGroup.value ? t('bindings.inventory.introGroup') : t('bindings.inventory.intro')
})
const members = computed(() => certGroupRows(inventoryOptions(data.value?.inventory, 'cert_group')))
const policies = computed(() => inventoryOptions(data.value?.inventory, 'server_policy'))
const snis = computed(() => inventoryOptions(data.value?.inventory, 'sni'))
const vdoms = computed(() => vdomRows(data.value?.inventory))
const none = () => t('common.none')
const list = (names: readonly string[]) =>
  names.length > 0 ? names.join(t('common.listSeparator')) : none()
const unsupportedLabel = (code: string) =>
  te(`bindings.inventory.unsupported.${code}`) ? t(`bindings.inventory.unsupported.${code}`) : code

function status(row: ScopeOption) {
  if (row.unsupported) {
    return h(StatusBadge, { status: 'unknown', label: unsupportedLabel(row.unsupported) })
  }
  // FortiADC (M5 WP-4b, WP-4c): not on the device; a push creates it if the binding says so.
  const label =
    replacedGroup(row) === null
      ? t('bindings.inventory.supported')
      : t('bindings.inventory.canCreate')
  return h(StatusBadge, { status: 'valid', label })
}

/** FortiWeb ADOMs (M5 WP-2i): which ADOM an option is in; shown by default when the target
 * lists an ADOM besides root to read. */
const listsAdoms = computed(() => listsOtherAdoms(props.target.params.adoms))
const adomColumn = (): TableColumnDef<ScopeOption> => ({
  key: 'adom',
  title: t('bindings.inventory.columns.adom'),
  defaultVisible: listsAdoms.value,
  defaultWidth: 140,
  ellipsis: true,
  render: (row) => adomOf(row.scope),
})

const policyColumns = (): TableColumnDef<ScopeOption>[] => [
  {
    key: 'policy',
    title: t('bindings.inventory.columns.policy'),
    defaultVisible: true,
    defaultWidth: 200,
    pin: 'start',
    ellipsis: true,
    render: (row) => String(row.scope.policy ?? ''),
  },
  adomColumn(),
  {
    key: 'certificate',
    title: t('bindings.inventory.columns.certificate'),
    defaultVisible: true,
    defaultWidth: 220,
    ellipsis: true,
    render: (row) => row.details.certificate ?? none(),
  },
  {
    key: 'sni',
    title: t('bindings.inventory.columns.policySni'),
    defaultVisible: true,
    defaultWidth: 200,
    ellipsis: true,
    render: (row) => row.details.sni ?? none(),
  },
  {
    key: 'status',
    title: t('bindings.inventory.columns.status'),
    defaultVisible: true,
    defaultWidth: 200,
    render: status,
  },
]

const sniColumns = (): TableColumnDef<ScopeOption>[] => [
  {
    key: 'sni',
    title: t('bindings.inventory.columns.sni'),
    defaultVisible: true,
    defaultWidth: 200,
    pin: 'start',
    ellipsis: true,
    render: (row) => String(row.scope.sni ?? ''),
  },
  {
    key: 'domain',
    title: t('bindings.inventory.columns.domain'),
    defaultVisible: true,
    defaultWidth: 200,
    ellipsis: true,
    render: (row) => String(row.scope.domain ?? ''),
  },
  adomColumn(),
  {
    key: 'certificate',
    title: t('bindings.inventory.columns.certificate'),
    defaultVisible: true,
    defaultWidth: 220,
    ellipsis: true,
    render: (row) => row.details.certificate ?? none(),
  },
  {
    key: 'used_by',
    title: t('bindings.inventory.columns.usedBy'),
    defaultVisible: true,
    defaultWidth: 220,
    ellipsis: true,
    render: (row) =>
      row.used_by.length > 0
        ? list(row.used_by)
        : h(NText, { type: 'warning' }, () => t('bindings.inventory.unused')),
  },
  {
    key: 'status',
    title: t('bindings.inventory.columns.status'),
    defaultVisible: true,
    defaultWidth: 200,
    render: status,
  },
]

/** The certificate a VDOM's setting uses, or why the service cannot be bound there. */
function vdomCell(option: ScopeOption | null) {
  if (option === null) return none()
  if (option.unsupported) {
    return h(StatusBadge, { status: 'unknown', label: unsupportedLabel(option.unsupported) })
  }
  return option.details.certificate ?? none()
}

const vdomColumns = (): TableColumnDef<VdomRow>[] => [
  {
    key: 'vdom',
    title: t('bindings.inventory.columns.vdom'),
    defaultVisible: true,
    defaultWidth: 180,
    pin: 'start',
    ellipsis: true,
    render: (row) => row.vdom,
  },
  {
    key: 'sslvpn',
    title: t('bindings.inventory.columns.sslvpn'),
    defaultVisible: true,
    defaultWidth: 240,
    ellipsis: true,
    render: (row) => vdomCell(row.sslvpn),
  },
  {
    key: 'auth',
    title: t('bindings.inventory.columns.auth'),
    defaultVisible: true,
    defaultWidth: 240,
    ellipsis: true,
    render: (row) => vdomCell(row.auth),
  },
]

/** Who shares a certificate group: every VDOM, or the one that owns it (M5 WP-4i). */
function placeText(row: CertGroupRow): string {
  if (row.place === 'global') return t('topology.node.globalGroup')
  return row.place === 'every'
    ? t('bindings.inventory.everyVdom')
    : String(row.option.scope.vdom ?? '')
}

/** One name per line, each cut to the column's width with the whole name as its tooltip. */
const lines = (names: readonly string[]) =>
  names.map((name) =>
    h('div', { title: name, style: 'overflow: hidden; text-overflow: ellipsis; white-space: nowrap' }, name),
  )

/** FortiADC (M5 WP-4). The place is shown by default when the device lists one besides root. */
const memberColumns = (): TableColumnDef<CertGroupRow>[] => [
  {
    key: 'group',
    title: t('bindings.inventory.columns.group'),
    defaultVisible: true,
    defaultWidth: 220,
    pin: 'start',
    ellipsis: true,
    render: (row) => String(row.option.scope.group ?? ''),
  },
  {
    key: 'member',
    title: t('bindings.inventory.columns.member'),
    defaultVisible: true,
    defaultWidth: 130,
    // The default member answers clients no other certificate of the group matches.
    render: ({ option }) =>
      option.details.default
        ? `${option.scope.member ?? ''} · ${t('bindings.virtualServer.default')}`
        : String(option.scope.member ?? ''),
  },
  {
    // The key of the column as it was, so stored column settings still apply.
    key: 'vdom',
    title: t('bindings.inventory.columns.place'),
    defaultVisible: members.value.some((row) => row.option.scope.vdom !== 'root'),
    defaultWidth: 190,
    ellipsis: true,
    render: placeText,
  },
  {
    key: 'certificate',
    title: t('bindings.inventory.columns.certificate'),
    defaultVisible: true,
    defaultWidth: 220,
    ellipsis: true,
    render: (row) => row.option.details.certificate ?? none(),
  },
  {
    key: 'profile',
    title: t('bindings.inventory.columns.profile'),
    defaultVisible: true,
    defaultWidth: 220,
    render: (row) => (row.profiles.length > 0 ? lines(row.profiles) : none()),
  },
  {
    key: 'used_by',
    title: t('bindings.inventory.columns.usedByVirtualServer'),
    defaultVisible: true,
    defaultWidth: 220,
    render: (row) =>
      row.servers.length > 0
        ? lines(row.servers)
        : h(NText, { type: 'warning' }, () => t('bindings.inventory.unusedGroup')),
  },
  {
    key: 'status',
    title: t('bindings.inventory.columns.status'),
    defaultVisible: true,
    defaultWidth: 200,
    render: (row) => status(row.option),
  },
]

const onSaveError = (e: unknown) =>
  message.error(t('preferences.saveFailed', { error: describe(e) }))
const policiesCtl = useTableColumns<ScopeOption>(
  'target_inventory_policies',
  policyColumns,
  onSaveError,
)
const snisCtl = useTableColumns<ScopeOption>('target_inventory_snis', sniColumns, onSaveError)
const vdomsCtl = useTableColumns<VdomRow>('target_inventory_vdoms', vdomColumns, onSaveError)
const membersCtl = useTableColumns<CertGroupRow>(
  'target_inventory_groups',
  memberColumns,
  onSaveError,
)

async function load(): Promise<void> {
  loading.value = true
  try {
    data.value = await targetsApi.inventory(props.target.id)
  } catch (e) {
    error.value = describe(e)
  } finally {
    loading.value = false
  }
}

async function readNow(): Promise<void> {
  reading.value = true
  error.value = null
  try {
    data.value = await targetsApi.readInventory(props.target.id)
    message.success(t('bindings.inventory.readDone'))
  } catch (e) {
    error.value = describeRead(e)
  } finally {
    reading.value = false
  }
}

watch(
  () => props.version,
  () => void load(),
)
onMounted(load)
</script>

<template>
  <n-card>
    <template #header>
      <card-header :title="title">
        <action-button
          v-if="canManage && target.credential_set"
          :loading="reading"
          @click="readNow"
        >
          {{ t('bindings.inventory.read') }}
        </action-button>
      </card-header>
    </template>
    <div class="stack-sm">
      <n-text depth="3">
        {{ intro }}
        {{
          data?.read_at
            ? t('bindings.inventory.readAt', { time: labels.dateTime(data.read_at) })
            : t('bindings.inventory.never')
        }}
      </n-text>
      <n-alert
        v-if="error"
        type="error"
        :show-icon="false"
      >
        {{ error }}
      </n-alert>
      <n-alert
        v-if="data?.inventory?.truncated"
        type="warning"
        :show-icon="false"
      >
        {{ t('bindings.inventory.truncated') }}
      </n-alert>
      <template v-if="data?.inventory && byVdom">
        <div class="crx-table-tools">
          <n-text strong>
            {{ t('bindings.inventory.vdoms') }}
          </n-text>
          <table-column-settings :controller="vdomsCtl" />
        </div>
        <n-data-table
          size="small"
          :single-line="true"
          :columns="vdomsCtl.tableColumns.value"
          :data="vdoms"
          :loading="loading || reading"
          :row-key="(row: VdomRow) => row.vdom"
          :scroll-x="vdomsCtl.scrollX.value"
          table-layout="fixed"
          :data-table-key="vdomsCtl.tableKey"
        >
          <template #empty>
            {{ t('bindings.inventory.empty') }}
          </template>
        </n-data-table>
      </template>
      <template v-else-if="data?.inventory && byGroup">
        <div class="crx-table-tools">
          <n-text strong>
            {{ t('bindings.inventory.groups') }}
          </n-text>
          <table-column-settings :controller="membersCtl" />
        </div>
        <n-data-table
          size="small"
          :single-line="true"
          :columns="membersCtl.tableColumns.value"
          :data="members"
          :loading="loading || reading"
          :row-key="(row: CertGroupRow) => scopeKey(row.option.scope)"
          :scroll-x="membersCtl.scrollX.value"
          table-layout="fixed"
          :data-table-key="membersCtl.tableKey"
        >
          <template #empty>
            {{ t('bindings.inventory.empty') }}
          </template>
        </n-data-table>
      </template>
      <template v-else-if="data?.inventory">
        <div class="crx-table-tools">
          <n-text strong>
            {{ t('bindings.inventory.policies') }}
          </n-text>
          <table-column-settings :controller="policiesCtl" />
        </div>
        <n-data-table
          size="small"
          :single-line="true"
          :columns="policiesCtl.tableColumns.value"
          :data="policies"
          :loading="loading || reading"
          :row-key="(row: ScopeOption) => scopeKey(row.scope)"
          :scroll-x="policiesCtl.scrollX.value"
          table-layout="fixed"
          :data-table-key="policiesCtl.tableKey"
        >
          <template #empty>
            {{ t('bindings.inventory.empty') }}
          </template>
        </n-data-table>
        <div class="crx-table-tools">
          <n-text strong>
            {{ t('bindings.inventory.snis') }}
          </n-text>
          <table-column-settings :controller="snisCtl" />
        </div>
        <n-data-table
          size="small"
          :single-line="true"
          :columns="snisCtl.tableColumns.value"
          :data="snis"
          :loading="loading || reading"
          :row-key="(row: ScopeOption) => scopeKey(row.scope)"
          :scroll-x="snisCtl.scrollX.value"
          table-layout="fixed"
          :data-table-key="snisCtl.tableKey"
        >
          <template #empty>
            {{ t('bindings.inventory.empty') }}
          </template>
        </n-data-table>
      </template>
    </div>
  </n-card>
</template>

<style scoped>
.stack-sm {
  display: flex;
  flex-direction: column;
  gap: var(--space-3);
}
</style>
