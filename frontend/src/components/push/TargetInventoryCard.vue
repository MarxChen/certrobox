<script setup lang="ts">
/**
 * What the device offers, as last read (M5 WP-2b, W2b-a): the server policies with the
 * certificate each uses, and the SNI entries with the server policies using each SNI
 * configuration (N3). For FortiGate (M5 WP-3) one table of VDOMs with the certificate their
 * SSL VPN and authentication settings use. For FortiADC (M5 WP-4j) one table of virtual servers
 * with the certificate each uses, and one of the DNS setting and the real server SSL profiles,
 * which name their certificate themselves (M5 WP-4n). Read-only; "Read from the device" needs `target.manage` (the
 * agent logs in with the target's credential; the API audits it).
 */
import { NAlert, NCard, NDataTable, NText, useMessage } from 'naive-ui'
import { computed, h, onMounted, ref, watch } from 'vue'
import { useI18n } from 'vue-i18n'

import {
  targetsApi,
  type Binding,
  type ScopeOption,
  type Target,
  type TargetInventory,
} from '@/api/targets'
import ActionButton from '@/components/ActionButton.vue'
import CardHeader from '@/components/CardHeader.vue'
import { boldLines, cellLines, namedLines } from '@/components/cellLines'
import StatusBadge from '@/components/StatusBadge.vue'
import TableColumnSettings from '@/components/table-columns/TableColumnSettings.vue'
import {
  useTableColumns,
  type TableColumnDef,
} from '@/components/table-columns/useTableColumns'
import {
  adomOf,
  inventoryOptions,
  listsOtherAdoms,
  scopeKey,
  vdomRows,
  type VdomRow,
} from '@/composables/targets'
import {
  DNS_TLS,
  SERVER_SSL,
  directRows,
  dnsIsOff,
  usersOf,
  type DirectRow,
} from '@/composables/directServices'
import { useApiError } from '@/composables/useApiError'
import { useInventoryReadError } from '@/composables/useInventoryReadError'
import { useLabels } from '@/composables/useLabels'
import { usePushLabels } from '@/composables/usePushLabels'
import {
  BY_VIRTUAL_SERVER,
  bindingAt,
  knownCertificate,
  readIsOutdated,
  virtualServerRows,
  type VirtualServerRow,
} from '@/composables/virtualServers'

const props = defineProps<{
  target: Target
  canManage: boolean
  /** Changed by the page after it read the device itself (the delete dialog). */
  version?: number
  bindings: readonly Binding[]
}>()
const emit = defineEmits<{ read: [] }>()

const i18n = useI18n()
const { t } = i18n
const te = (key: string) => i18n.te(key)
const message = useMessage()
const describe = useApiError()
const describeRead = useInventoryReadError()
const labels = useLabels()
const pushLabels = usePushLabels()

const data = ref<TargetInventory | null>(null)
const loading = ref(false)
const reading = ref(false)
const error = ref<string | null>(null)

/** FortiGate (M5 WP-3) lists its VDOMs, FortiADC (M5 WP-4j) its virtual servers, FortiWeb its
 * server policies and SNI entries. */
const byVdom = computed(() => props.target.kind === 'fortigate')
const byServer = computed(() => props.target.kind === 'fortiadc')
const title = computed(() => {
  if (byVdom.value) return t('bindings.inventory.titleVdom')
  return byServer.value ? t('bindings.inventory.titleServer') : t('bindings.inventory.title')
})
const intro = computed(() => {
  if (byVdom.value) return t('bindings.inventory.introVdom')
  return byServer.value ? t('bindings.inventory.introServer') : t('bindings.inventory.intro')
})
const groups = computed(() => inventoryOptions(data.value?.inventory, BY_VIRTUAL_SERVER))
const servers = computed(() => virtualServerRows(groups.value))
const direct = computed(() => directRows(data.value?.inventory))
const directHasVdoms = computed(
  () =>
    servers.value.some((row) => row.vdom !== null) ||
    direct.value.some(({ option }) => (option.scope.vdom ?? 'root') !== 'root'),
)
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
  return h(StatusBadge, { status: 'valid', label: t('bindings.inventory.supported') })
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

/** The certificate a place uses: under the library's name and version when it is there, with its
 * name on the device below. */
function certificateInUse({ option }: { option: ScopeOption }) {
  const name = option.details.certificate
  if (!name) return none()
  const known = knownCertificate(option, data.value?.certificates)
  return known
    ? [
        cellLines([pushLabels.knownCertificate(known)]),
        h(NText, { depth: 3 }, () => cellLines([name])),
      ]
    : cellLines([name])
}

function serverStatus(row: VirtualServerRow) {
  if (bindingAt(row.option, props.bindings) ?? bindingAt(row.create, props.bindings)) {
    return h(StatusBadge, { status: 'valid', label: t('bindings.inventory.bound') })
  }
  return row.needsCreate
    ? h(StatusBadge, { status: 'valid', label: t('bindings.inventory.canCreate') })
    : status(row.option)
}

const serverKey = (row: VirtualServerRow) =>
  `${row.vdom ?? ''}/${row.name}/${scopeKey(row.option.scope)}`

/** FortiADC (M5 WP-4j, the owner's order of 2026-12-26; address and SNI: M5 WP-4l). */
const serverColumns = (): TableColumnDef<VirtualServerRow>[] => [
  {
    key: 'server',
    title: t('bindings.virtualServer.server'),
    defaultVisible: true,
    defaultWidth: 220,
    pin: 'start',
    render: (row) => boldLines([row.name]),
  },
  {
    key: 'address',
    title: t('bindings.virtualServer.address'),
    defaultVisible: true,
    defaultWidth: 150,
    ellipsis: true,
    render: (row) => row.address ?? none(),
  },
  {
    key: 'profile',
    title: t('bindings.virtualServer.sslProfile'),
    defaultVisible: true,
    defaultWidth: 220,
    render: (row) => namedLines(pushLabels.sslProfileLines(row.profile)),
  },
  {
    key: 'client_sni',
    title: t('bindings.virtualServer.sni'),
    defaultVisible: true,
    defaultWidth: 80,
    ellipsis: true,
    render: (row) => pushLabels.clientSni(row.clientSni),
  },
  {
    key: 'vdom',
    title: t('bindings.inventory.columns.vdom'),
    // A unit without virtual domains names none.
    defaultVisible: servers.value.some((row) => row.vdom !== null),
    defaultWidth: 100,
    ellipsis: true,
    render: (row) => row.vdom ?? none(),
  },
  {
    key: 'group',
    title: t('bindings.inventory.columns.group'),
    defaultVisible: true,
    defaultWidth: 220,
    ellipsis: true,
    render: (row) => row.group,
  },
  {
    key: 'member',
    title: t('bindings.inventory.columns.member'),
    defaultVisible: true,
    defaultWidth: 120,
    // The default member answers clients no other certificate of the group matches.
    render: ({ option }) =>
      option.details.default
        ? `${option.scope.member ?? ''} · ${t('bindings.virtualServer.default')}`
        : String(option.scope.member ?? ''),
  },
  {
    key: 'certificate',
    title: t('bindings.inventory.columns.certificate'),
    defaultVisible: true,
    defaultWidth: 280,
    render: certificateInUse,
  },
  {
    key: 'status',
    title: t('bindings.inventory.columns.status'),
    defaultVisible: true,
    defaultWidth: 200,
    render: serverStatus,
  },
]

function directStatus({ service, option }: DirectRow) {
  if (bindingAt(option, props.bindings, service)) {
    return h(StatusBadge, { status: 'valid', label: t('bindings.inventory.bound') })
  }
  return service === DNS_TLS && dnsIsOff(option)
    ? h(StatusBadge, { status: 'unknown', label: t('bindings.inventory.dnsOff') })
    : status(option)
}

/** What a setting is used by: the ports of the DNS services, or the virtual servers. */
function directUse({ service, option }: DirectRow) {
  if (service === DNS_TLS) return cellLines(pushLabels.dnsPortLines(option))
  const users = usersOf(option)
  return cellLines(users.length > 0 ? users : [t('bindings.inventory.unusedProfile')])
}

/** FortiADC: the settings that name one certificate themselves, which the list of virtual servers
 * cannot show (the owner's wish of 2026-12-31). */
const directColumns = (): TableColumnDef<DirectRow>[] => [
  {
    key: 'service',
    title: t('bindings.inventory.columns.service'),
    defaultVisible: true,
    defaultWidth: 220,
    pin: 'start',
    render: ({ service, option }) =>
      namedLines([
        pushLabels.service(service),
        ...(service === SERVER_SSL ? [String(option.scope.profile ?? '')] : []),
      ]),
  },
  {
    key: 'use',
    title: t('bindings.inventory.columns.use'),
    defaultVisible: true,
    defaultWidth: 260,
    render: directUse,
  },
  {
    key: 'vdom',
    title: t('bindings.inventory.columns.vdom'),
    // A unit without virtual domains has everything in `root`.
    defaultVisible: directHasVdoms.value,
    defaultWidth: 100,
    ellipsis: true,
    render: ({ option }) => (directHasVdoms.value ? String(option.scope.vdom) : none()),
  },
  {
    key: 'certificate',
    title: t('bindings.inventory.columns.certificate'),
    defaultVisible: true,
    defaultWidth: 280,
    render: certificateInUse,
  },
  {
    key: 'status',
    title: t('bindings.inventory.columns.status'),
    defaultVisible: true,
    defaultWidth: 200,
    render: directStatus,
  },
]
const directKey = ({ service, option }: DirectRow) => `${service}/${scopeKey(option.scope)}`

const onSaveError = (e: unknown) =>
  message.error(t('preferences.saveFailed', { error: describe(e) }))
const policiesCtl = useTableColumns<ScopeOption>(
  'target_inventory_policies',
  policyColumns,
  onSaveError,
)
const snisCtl = useTableColumns<ScopeOption>('target_inventory_snis', sniColumns, onSaveError)
const vdomsCtl = useTableColumns<VdomRow>('target_inventory_vdoms', vdomColumns, onSaveError)
const serversCtl = useTableColumns<VirtualServerRow>(
  'target_inventory_servers',
  serverColumns,
  onSaveError,
)
const directCtl = useTableColumns<DirectRow>('target_inventory_direct', directColumns, onSaveError)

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
    emit('read')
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
      <template v-else-if="data?.inventory && byServer">
        <n-alert
          v-if="readIsOutdated(groups)"
          type="warning"
          :show-icon="false"
        >
          {{ t('bindings.inventory.outdated') }}
        </n-alert>
        <div class="crx-table-tools">
          <n-text strong>
            {{ t('bindings.virtualServer.server') }}
          </n-text>
          <table-column-settings :controller="serversCtl" />
        </div>
        <n-data-table
          size="small"
          :single-line="true"
          :columns="serversCtl.tableColumns.value"
          :data="servers"
          :loading="loading || reading"
          :row-key="serverKey"
          :scroll-x="serversCtl.scrollX.value"
          table-layout="fixed"
          :data-table-key="serversCtl.tableKey"
        >
          <template #empty>
            {{ t('bindings.inventory.empty') }}
          </template>
        </n-data-table>
        <div class="crx-table-tools">
          <n-text strong>
            {{ t('bindings.inventory.directServices') }}
          </n-text>
          <table-column-settings :controller="directCtl" />
        </div>
        <n-data-table
          size="small"
          :single-line="true"
          :columns="directCtl.tableColumns.value"
          :data="direct"
          :loading="loading || reading"
          :row-key="directKey"
          :scroll-x="directCtl.scrollX.value"
          table-layout="fixed"
          :data-table-key="directCtl.tableKey"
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
