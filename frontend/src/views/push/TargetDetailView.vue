<script setup lang="ts">
/**
 * One push target (M4 WP-4a): its settings, device credential (write-only), management
 * certificate pins, lock, and bindings. Viewing needs `cert.read`; every change needs
 * `target.manage` in the target's Site (W4-b). Pushing comes with WP-4b. Deleting a binding
 * may also take its certificate off the device (WP-7; `target.manage` and `push.execute`).
 */
import {
  NAlert,
  NButton,
  NCard,
  NCheckbox,
  NDataTable,
  NDescriptions,
  NDescriptionsItem,
  NForm,
  NFormItem,
  NInput,
  NModal,
  NSpace,
  NSpin,
  NText,
  useMessage,
} from 'naive-ui'
import { computed, h, onMounted, ref } from 'vue'
import { useI18n } from 'vue-i18n'
import { useRouter } from 'vue-router'

import { pushApi } from '@/api/pushJobs'
import {
  targetsApi,
  type Binding,
  type DeviceKind,
  type RemovalCheck,
  type Target,
} from '@/api/targets'
import { sitesApi, tenantsApi, type Site, type Tenant } from '@/api/tenants'
import ActionButton from '@/components/ActionButton.vue'
import CardHeader from '@/components/CardHeader.vue'
import BindingDialog from '@/components/push/BindingDialog.vue'
import CredentialDialog from '@/components/push/CredentialDialog.vue'
import PushDialog from '@/components/push/PushDialog.vue'
import PushJobsTable from '@/components/push/PushJobsTable.vue'
import TargetDialog from '@/components/push/TargetDialog.vue'
import TargetInventoryCard from '@/components/push/TargetInventoryCard.vue'
import TargetPinsCard from '@/components/push/TargetPinsCard.vue'
import { useBindingCheck } from '@/components/push/useBindingCheck'
import StatusBadge from '@/components/StatusBadge.vue'
import TableColumnSettings from '@/components/table-columns/TableColumnSettings.vue'
import {
  useTableColumns,
  type TableColumnDef,
} from '@/components/table-columns/useTableColumns'
import { cellLines, namedLines } from '@/components/cellLines'
import { tableButton } from '@/components/tableButton'
import { tableLink } from '@/components/TableLink'
import { canCheck } from '@/composables/bindingCheck'
import type { BindingRow } from '@/composables/bindingRows'
import {
  canRemoveFromDevice,
  removalNote,
  removalState,
  removalUsers,
  servedThrough,
  serverName,
  serviceAvailable,
  shownParams,
  targetGaps,
  type RemovalState,
} from '@/composables/targets'
import { useApiError } from '@/composables/useApiError'
import { useConfirmDialog } from '@/composables/useConfirmDialog'
import { useInventoryReadError } from '@/composables/useInventoryReadError'
import { useLabels } from '@/composables/useLabels'
import { usePushLabels } from '@/composables/usePushLabels'
import {
  BY_VIRTUAL_SERVER,
  keptInGlobal,
  shownScope,
  vdomsOf,
} from '@/composables/virtualServers'
import { useAuthStore } from '@/stores/auth'
import { useBreadcrumbLabel } from '@/stores/breadcrumbs'

const props = defineProps<{ id: string }>()

const i18n = useI18n()
const { t } = i18n
const te = (key: string) => i18n.te(key)
const router = useRouter()
const auth = useAuthStore()
const message = useMessage()
const confirm = useConfirmDialog()
const describe = useApiError()
const labels = useLabels()

const target = ref<Target | null>(null)
const bindings = ref<Binding[]>([])
const checks = useBindingCheck(bindings)
const { rows } = checks
const kinds = ref<DeviceKind[]>([])
const tenants = ref<Tenant[]>([])
const sites = ref<Site[]>([])
const loading = ref(false)
const error = ref<string | null>(null)

useBreadcrumbLabel(() => target.value?.name)

const kind = computed(() => kinds.value.find((k) => k.kind === target.value?.kind) ?? null)
const canManage = computed(
  () =>
    target.value !== null &&
    auth.can('target.manage', { tenantId: target.value.tenant_id, siteId: target.value.site_id }),
)
const tenantName = computed(() => new Map(tenants.value.map((x) => [x.id, x.name])))
const manageableSites = computed(() =>
  sites.value.filter(
    (s) =>
      s.tenant_id === target.value?.tenant_id &&
      auth.can('target.manage', { tenantId: s.tenant_id, siteId: s.id }),
  ),
)
const params = computed(() => shownParams(kind.value?.params, target.value?.params ?? {}))
const gaps = computed(() => (target.value ? targetGaps(target.value, kind.value) : []))

const siteLabel = computed(() => {
  if (!target.value) return ''
  const site = sites.value.find((s) => s.id === target.value?.site_id)?.name ?? target.value.site_id
  const tenant = tenantName.value.get(target.value.tenant_id)
  return tenant ? `${tenant} / ${site}` : site
})

const pushLabels = usePushLabels()
/** The binding's service with its scope (M5 WP-1), e.g. "SSL VPN (VDOM: root)". */
const serviceLabel = (binding: Binding) => pushLabels.placed(binding)
const paramLabel = (name: string) =>
  te(`targets.fields.${name}`) ? t(`targets.fields.${name}`) : name
const paramText = (value: unknown) =>
  typeof value === 'boolean' ? t(value ? 'common.yes' : 'common.no') : String(value)
const lockLabel = (code: string | null) =>
  code && te(`targets.lockCodes.${code}`) ? t(`targets.lockCodes.${code}`) : (code ?? '')

async function load(): Promise<void> {
  loading.value = true
  error.value = null
  try {
    const [found, list] = await Promise.all([
      targetsApi.get(props.id),
      targetsApi.bindings(props.id),
    ])
    target.value = found
    bindings.value = list
  } catch (e) {
    error.value = describe(e)
  } finally {
    loading.value = false
  }
}

function updated(next: Target): void {
  target.value = next
}

// --- target --------------------------------------------------------------------------------

const showEdit = ref(false)

function onSaved(next: Target): void {
  target.value = next
  message.success(t('common.saved'))
}

function removeTarget(): void {
  const current = target.value
  if (!current) return
  confirm({
    danger: true,
    title: t('targets.deleteTitle'),
    content: t('targets.deleteConfirm', { name: current.name }),
    positiveText: t('common.delete'),
    negativeText: t('common.cancel'),
    onPositiveClick: async () => {
      try {
        await targetsApi.remove(current.id)
        message.success(t('common.deleted'))
        await router.replace({ name: 'targets' })
      } catch (e) {
        message.error(describe(e))
      }
    },
  })
}

// --- credential ----------------------------------------------------------------------------

const showCredential = ref(false)
/** The credential's fields that are not secret, as stored (WP-4c), e.g. the token ID. */
const publicFields = computed(() =>
  Object.entries(target.value?.credential_public ?? {}).map(
    ([name, value]) => [name, String(value)] as const,
  ),
)
/** The kind's credential fields that are not secret (shown once entered again). */
const kindPublicFields = computed(() =>
  Object.entries(kind.value?.credential.properties ?? {})
    .filter(([, prop]) => !prop.writeOnly)
    .map(([name]) => name),
)

async function onCredentialSaved(): Promise<void> {
  message.success(t('targets.credential.saved'))
  target.value = await targetsApi.get(props.id)
}

// --- lock ----------------------------------------------------------------------------------

const showUnlock = ref(false)
const unlockReason = ref('')
const unlocking = ref(false)
const unlockError = ref<string | null>(null)

function openUnlock(): void {
  unlockReason.value = ''
  unlockError.value = null
  showUnlock.value = true
}

async function unlock(): Promise<void> {
  const reason = unlockReason.value.trim()
  if (!reason) return
  unlocking.value = true
  unlockError.value = null
  try {
    target.value = await targetsApi.unlock(props.id, reason)
    showUnlock.value = false
    message.success(t('targets.lock.unlocked'))
  } catch (e) {
    unlockError.value = describe(e)
  } finally {
    unlocking.value = false
  }
}

// --- bindings ------------------------------------------------------------------------------

const showBinding = ref(false)
const editingBinding = ref<Binding | null>(null)
/** The virtual server of the row being edited (FortiADC). */
const editingServer = ref<string | null>(null)
const takenServices = computed(() => bindings.value.map((b) => b.service))
const canAddBinding = computed(
  () =>
    canManage.value &&
    (kind.value?.services ?? []).some((s) => serviceAvailable(kind.value, s, takenServices.value)),
)

function openBinding(row: BindingRow | null): void {
  editingBinding.value = row?.binding ?? null
  editingServer.value = row?.server?.id ?? null
  showBinding.value = true
}

async function onBindingSaved(): Promise<void> {
  message.success(t('common.saved'))
  const [list, found] = await Promise.all([targetsApi.bindings(props.id), targetsApi.get(props.id)])
  bindings.value = list
  target.value = found
}

/** Changed after the delete dialog read the device, so the inventory card shows it too. */
const inventoryVersion = ref(0)
const describeRead = useInventoryReadError()

/** After a new read of the device: the bindings show which virtual servers use them now (M5
 * WP-4j). The list on the page stays when this fails; the next load brings it. */
async function onDeviceRead(): Promise<void> {
  bindings.value = await targetsApi.bindings(props.id).catch(() => bindings.value)
}

function onDialogRead(): void {
  inventoryVersion.value += 1
  void onDeviceRead()
}

function removeBinding(binding: Binding): void {
  const offerRemove = canRemoveFromDevice(kind.value, binding.service, {
    manage: canManage.value,
    push: canPush.value,
  })
  // M5 WP-2b (W2b-b): a service without a factory object removes the certificate only when
  // nothing on the device uses it; the dialog checks the last read first.
  const unused = offerRemove && (kind.value?.remove_when_unused ?? []).includes(binding.service)
  // WP-7: unticked by default; ticked = a remove job, the binding goes once it succeeds.
  const fromDevice = ref(false)
  const check = ref<RemovalCheck | null>(null)
  const checking = ref(unused)
  const rereading = ref(false)
  const checkError = ref<string | null>(null)
  const state = computed<RemovalState>(() => (unused ? removalState(check.value) : 'factory'))
  const text = () =>
    t(fromDevice.value ? 'bindings.deleteConfirmRemove' : 'bindings.deleteConfirm', {
      service: serviceLabel(binding),
      certificate: binding.certificate_name,
    })
  const setFromDevice = (value: boolean) => {
    fromDevice.value = value
    // The title and the confirming button say what will happen (WP-7 check 2).
    dialog.title = t(value ? 'bindings.deleteTitleRemove' : 'bindings.deleteTitle')
    dialog.positiveText = t(value ? 'bindings.removeAction' : 'common.delete')
  }
  const loadCheck = async () => {
    checking.value = true
    checkError.value = null
    try {
      check.value = await targetsApi.removalCheck(binding.id)
    } catch (e) {
      check.value = null
      checkError.value = describe(e)
    } finally {
      checking.value = false
    }
    if (state.value === 'blocked' && fromDevice.value) setFromDevice(false)
  }
  const reread = async () => {
    rereading.value = true
    checkError.value = null
    try {
      await targetsApi.readInventory(binding.target_id)
      onDialogRead()
    } catch (e) {
      checkError.value = describeRead(e)
      return
    } finally {
      rereading.value = false
    }
    await loadCheck()
  }
  const removalText = (): string | null => {
    if (checking.value) return t('bindings.removal.checking')
    const note = removalNote(check.value)
    if (note === null) return null
    return t(`bindings.removal.${note}`, {
      time: labels.dateTime(check.value?.read_at),
      users: removalUsers(check.value).join(t('common.listSeparator')) || t('common.none'),
      certificate: check.value?.restore_object ?? '',
      group: check.value?.restore_group ?? '',
    })
  }
  /** M5 WP-4k: only the group member the push added goes, not a group created for it (WP-4p). */
  const takesBack = () => binding.adds_entry === true && !check.value?.restore_group
  /** M5 WP-4c: the removal may put back what was there before the push. */
  const putsBack = () =>
    check.value?.restore_object != null ||
    check.value?.restore_group != null ||
    check.value?.restore_empty === true
  const restores = () => putsBack() && state.value !== 'removable'
  const checkboxText = () => {
    if (!unused) return t('bindings.removeFromDevice')
    if (takesBack()) return t('bindings.removeFromDeviceTakeBack')
    return t(restores() ? 'bindings.removeFromDeviceRestore' : 'bindings.removeFromDeviceUnused')
  }
  const hintText = () => {
    if (!unused) return t('bindings.removeFromDeviceHint')
    if (takesBack()) return t('bindings.removeFromDeviceTakeBackHint')
    // Told whatever the last read says: the job decides on the device.
    return t(
      putsBack()
        ?'bindings.removeFromDeviceRestoreHint'
        : 'bindings.removeFromDeviceUnusedHint',
    )
  }
  const warns = () => ['blocked', 'restore', 'takeBack'].includes(state.value)
  const unusedPart = () => {
    const note = removalText()
    return [
      note
        ? h(NText, { type: warns() ? 'warning' : undefined, depth: warns() ? undefined : 3 }, () => note)
        : null,
      checkError.value ? h(NText, { type: 'error' }, () => checkError.value) : null,
      !checking.value && target.value?.credential_set
        ? h(
            'div',
            h(ActionButton, { loading: rereading.value, onClick: () => void reread() }, () =>
              t('bindings.removal.reread'),
            ),
          )
        : null,
    ]
  }
  const removePart = () => [
    h(
      NCheckbox,
      {
        checked: fromDevice.value,
        disabled: unused && (checking.value || state.value === 'blocked'),
        'onUpdate:checked': setFromDevice,
      },
      checkboxText,
    ),
    ...(unused ? unusedPart() : []),
    fromDevice.value ? h(NText, { depth: 3 }, hintText) : null,
  ]
  // M5 WP-4m: the list has a row for each, and all of them go.
  const sharing = pushLabels.sharing(binding)
  const sharedNote = () =>
    sharing === null
      ? null
      : h(NText, { type: 'warning' }, () => t('bindings.deleteShared', { names: sharing }))
  const dialog = confirm({
    danger: true,
    title: t('bindings.deleteTitle'),
    content: offerRemove || sharing !== null
      ? () =>
          h(NSpace, { vertical: true, size: 'small' }, () => [
            h('div', text()),
            sharedNote(),
            ...(offerRemove ? removePart() : []),
          ])
      : text(),
    positiveText: t('common.delete'),
    negativeText: t('common.cancel'),
    onPositiveClick: async () => {
      if (offerRemove && fromDevice.value) {
        try {
          const job = await pushApi.removeFromDevice(binding.id)
          message.info(t('bindings.removeQueued'))
          await router.push({ name: 'push-job-detail', params: { id: job.id } })
        } catch (e) {
          message.error(describe(e))
        }
        return
      }
      try {
        await targetsApi.removeBinding(binding.id)
        message.success(t('common.deleted'))
        bindings.value = bindings.value.filter((b) => b.id !== binding.id)
        if (target.value) {
          target.value = { ...target.value, binding_count: bindings.value.length }
        }
      } catch (e) {
        message.error(describe(e))
      }
    },
  })
  if (unused) void loadCheck()
}

/** FortiADC (M5 WP-4j, WP-4l; WP-4m: one row per virtual server): what the last read tells of the
 * row's virtual server. */
const byVirtualServer = computed(() =>
  (kind.value?.services ?? []).includes(BY_VIRTUAL_SERVER),
)
const vdomOf = ({ binding, server }: BindingRow) =>
  server === null ? vdomsOf(binding)[0] : (server.vdom ?? undefined)
const serverColumns = (): TableColumnDef<BindingRow>[] => [
  {
    key: 'server_address',
    title: t('bindings.virtualServer.address'),
    defaultVisible: true,
    defaultWidth: 150,
    ellipsis: true,
    render: ({ server }) => server?.address ?? t('common.none'),
  },
  {
    key: 'ssl_profile',
    title: t('bindings.virtualServer.sslProfile'),
    defaultVisible: true,
    defaultWidth: 220,
    render: (row) => namedLines(pushLabels.rowProfile(row)),
  },
  {
    key: 'client_sni',
    title: t('bindings.virtualServer.sni'),
    defaultVisible: true,
    defaultWidth: 80,
    ellipsis: true,
    render: ({ server }) => pushLabels.clientSni(server?.clientSni ?? null),
  },
  {
    key: 'vdom',
    title: t('bindings.inventory.columns.vdom'),
    // Not on a unit without virtual domains, where every place is `root`.
    defaultVisible: rows.value.some(
      (row) => (row.server?.vdom ?? null) !== null || (vdomOf(row) ?? 'root') !== 'root',
    ),
    defaultWidth: 100,
    ellipsis: true,
    render: (row) => vdomOf(row) ?? t('common.none'),
  },
  {
    key: 'group',
    title: t('bindings.inventory.columns.group'),
    defaultVisible: true,
    defaultWidth: 190,
    ellipsis: true,
    render: ({ binding }) => groupText(binding),
  },
]

/** The service, and below it the row's virtual server (its VDOM has a column); when none is known,
 * the certificate group and why: no virtual server uses it, or the last read does not tell. A line
 * each keeps the column narrow (the owner's wish of 2026-12-30, M5 WP-4q). A real server SSL
 * profile has one row, with the virtual servers that use it below each other (M5 WP-4n). */
function serverCell({ binding, server }: BindingRow) {
  const service = pushLabels.service(binding.service)
  if (server !== null) return namedLines([service, `(${server.name})`])
  const through = servedThrough(binding.service)
  if (through === null) return service
  const byGroup = binding.service === BY_VIRTUAL_SERVER
  const users = byGroup ? [] : (binding.usage?.used_by ?? []).map((n) => `(${serverName(n).name})`)
  if (users.length > 0) return namedLines([service, ...users])
  const first = cellLines(byGroup ? [service, `(${pushLabels.place(binding)})`] : [service])
  const [type, why] = binding.usage
    ? (['warning', t(`bindings.inventory.${through.unused}`)] as const)
    : (['default', t('bindings.virtualServer.unread')] as const)
  return [first, h(NText, { type, depth: binding.usage ? undefined : 3 }, () => cellLines([why]))]
}

function groupText(binding: Binding): string {
  if (binding.service !== BY_VIRTUAL_SERVER) return t('common.none')
  const { group, member } = shownScope(binding.scope)
  return member === undefined
    ? String(group)
    : `${group} · ${t('bindings.virtualServer.member', { member })}`
}

const bindingColumns = (): TableColumnDef<BindingRow>[] => [
  {
    key: 'service',
    title: t('bindings.service'),
    defaultVisible: true,
    // Room for a virtual server's name; each line of the cell is cut by itself.
    defaultWidth: byVirtualServer.value ? 190 : 130,
    pin: 'start',
    ellipsis: !byVirtualServer.value,
    render: (row) => (byVirtualServer.value ? serverCell(row) : serviceLabel(row.binding)),
  },
  ...(byVirtualServer.value ? serverColumns() : []),
  {
    key: 'certificate',
    title: t('bindings.certificate'),
    defaultVisible: true,
    defaultWidth: 200,
    ellipsis: true,
    render: ({ binding }) => [
      tableLink(
        { name: 'certificate-detail', params: { id: binding.certificate_id } },
        binding.certificate_name,
      ),
      // M5 WP-4p (O-7): every VDOM can use it.
      keptInGlobal(binding)
        ? h(NText, { depth: 3 }, () => cellLines([t('bindings.home.short')]))
        : null,
    ],
  },
  ...checks.columns(),
  {
    key: 'actions',
    title: t('common.actions'),
    defaultVisible: true,
    defaultWidth: 300,
    pin: 'end',
    className: 'crx-nowrap',
    render: (row) =>
      canManage.value || canPush.value
        ? h(NSpace, { size: 4, wrap: false }, () => [
            canPush.value && !target.value?.locked_at
              ? tableButton(t('push.pushNow'), () => openPush(row.binding), {
                  ariaLabel: t('push.pushNowLabel', {
                    target: row.binding.target_name,
                    service: pushLabels.row(row),
                  }),
                })
              : null,
            canPush.value && canCheck(row.check)
              ? tableButton(
                  checks.running.value.has(row.key) ? t('bindings.checking') : t('bindings.checkNow'),
                  () => void checks.check(row),
                  {
                    ariaLabel: t('bindings.checkNowLabel', {
                      target: row.binding.target_name,
                      service: pushLabels.row(row),
                    }),
                  },
                )
              : null,
            ...(canManage.value ? manageButtons(row) : []),
          ])
        : null,
  },
]

function manageButtons(row: BindingRow) {
  return [
    tableButton(t('common.edit'), () => openBinding(row), {
      ariaLabel: t('bindings.editLabel', { service: pushLabels.row(row) }),
    }),
    tableButton(t('common.delete'), () => removeBinding(row.binding), {
      danger: true,
      ariaLabel: t('bindings.deleteLabel', { service: pushLabels.row(row) }),
    }),
  ]
}

// --- push (WP-4b) -----------------------------------------------------------------------------

const canPush = computed(
  () =>
    target.value !== null &&
    auth.can('push.execute', { tenantId: target.value.tenant_id, siteId: target.value.site_id }),
)
const pushing = ref<Binding | null>(null)
const showPush = ref(false)
const historyError = ref<string | null>(null)

function openPush(binding: Binding): void {
  pushing.value = binding
  showPush.value = true
}

const bindingsCtl = useTableColumns<BindingRow>('target_bindings', bindingColumns, (e) =>
  message.error(t('preferences.saveFailed', { error: describe(e) })),
)

onMounted(async () => {
  const [kindList, tenantList, siteList] = await Promise.all([
    targetsApi.deviceKinds().catch(() => [] as DeviceKind[]),
    tenantsApi.list().catch(() => [] as Tenant[]),
    sitesApi.list().catch(() => [] as Site[]),
  ])
  kinds.value = kindList
  tenants.value = tenantList
  sites.value = siteList
  await load()
})
</script>

<template>
  <div class="stack">
    <n-alert
      v-if="error"
      key="error"
      type="error"
      :show-icon="false"
    >
      {{ error }}
    </n-alert>
    <n-spin
      v-if="loading && !target"
      key="loading"
      size="small"
    />

    <n-alert
      v-if="target?.locked_at"
      key="locked"
      type="error"
      :title="t('targets.lock.title')"
    >
      <p class="lock-text">
        {{
          t('targets.lock.body', {
            cause: lockLabel(target.lock_code),
            at: labels.dateTime(target.locked_at),
          })
        }}
      </p>
      <n-space v-if="canManage">
        <action-button
          danger
          @click="openUnlock"
        >
          {{ t('targets.lock.unlock') }}
        </action-button>
      </n-space>
    </n-alert>

    <n-card
      v-if="target"
      key="basics"
    >
      <template #header>
        <card-header :title="target.name">
          <template v-if="canManage">
            <action-button @click="showEdit = true">
              {{ t('common.edit') }}
            </action-button>
            <action-button
              danger
              @click="removeTarget"
            >
              {{ t('common.delete') }}
            </action-button>
          </template>
        </card-header>
      </template>
      <n-descriptions
        :column="1"
        label-placement="left"
      >
        <n-descriptions-item :label="t('targets.stateTitle')">
          <status-badge
            v-if="gaps.length === 0"
            status="valid"
            :label="t('targets.state.ready')"
          />
          <status-badge
            v-else-if="gaps.includes('locked')"
            status="critical"
            :label="t('targets.state.locked')"
          />
          <status-badge
            v-else
            status="unknown"
            :label="t('targets.state.incomplete')"
            :value="gaps.map((g) => t(`targets.gaps.${g}`)).join(t('common.listSeparator'))"
          />
        </n-descriptions-item>
        <n-descriptions-item :label="t('targets.kind')">
          {{ t(`targets.kinds.${target.kind}`) }}
        </n-descriptions-item>
        <n-descriptions-item :label="t('targets.site')">
          {{ siteLabel }}
        </n-descriptions-item>
        <n-descriptions-item :label="t('targets.address')">
          {{ target.host }}:{{ target.port }}
        </n-descriptions-item>
        <n-descriptions-item :label="t('targets.ip')">
          {{ target.ip ?? t('targets.ipNone') }}
        </n-descriptions-item>
        <n-descriptions-item
          v-for="(value, name) in params"
          :key="name"
          :label="paramLabel(String(name))"
        >
          {{ paramText(value) }}
        </n-descriptions-item>
        <n-descriptions-item :label="t('common.createdAt')">
          {{ labels.dateTime(target.created_at) }}
        </n-descriptions-item>
        <n-descriptions-item :label="t('targets.updatedAt')">
          {{ labels.dateTime(target.updated_at) }}
        </n-descriptions-item>
      </n-descriptions>
    </n-card>

    <n-card
      v-if="target"
      key="credential"
    >
      <template #header>
        <card-header :title="t('targets.credential.title')">
          <action-button
            v-if="canManage && kind"
            @click="showCredential = true"
          >
            {{ target.credential_set ? t('targets.credential.replace') : t('targets.credential.set') }}
          </action-button>
        </card-header>
      </template>
      <status-badge
        v-if="target.credential_set"
        status="valid"
        :label="t('targets.credential.isSet')"
        :value="labels.dateTime(target.credential_set_at)"
      />
      <status-badge
        v-else
        status="unknown"
        :label="t('targets.credential.notSet')"
      />
      <n-descriptions
        v-if="publicFields.length > 0"
        :column="1"
        label-placement="left"
        size="small"
        class="note"
      >
        <n-descriptions-item
          v-for="[name, value] in publicFields"
          :key="name"
          :label="paramLabel(name)"
        >
          <span class="crx-mono">{{ value }}</span>
        </n-descriptions-item>
      </n-descriptions>
      <n-text
        v-else-if="target.credential_set && kindPublicFields.length > 0"
        depth="3"
        class="crx-help note"
      >
        {{
          t('targets.credential.publicMissing', {
            fields: kindPublicFields.map(paramLabel).join(t('common.listSeparator')),
          })
        }}
      </n-text>
      <n-text
        depth="3"
        class="crx-help note"
      >
        {{ t('targets.credential.writeOnly') }}
      </n-text>
    </n-card>

    <target-pins-card
      v-if="target && kind?.management_service"
      key="pins"
      :target="target"
      :can-manage="canManage"
      @updated="updated"
    />

    <n-card
      v-if="target"
      key="bindings"
    >
      <template #header>
        <card-header :title="t('bindings.title')">
          <n-button
            v-if="canAddBinding"
            type="primary"
            @click="openBinding(null)"
          >
            {{ t('bindings.create') }}
          </n-button>
          <action-button
            v-if="bindings.length > 0"
            :aria-label="t('topology.openTargetLabel', { name: target.name })"
            @click="router.push({ name: 'topology', query: { target: target.id } })"
          >
            {{ t('topology.open') }}
          </action-button>
        </card-header>
      </template>
      <div class="crx-table-tools">
        <table-column-settings :controller="bindingsCtl" />
      </div>
      <n-data-table
        size="small"
        :single-line="true"
        :columns="bindingsCtl.tableColumns.value"
        :data="rows"
        :loading="loading"
        :row-key="(row: BindingRow) => row.key"
        :scroll-x="bindingsCtl.scrollX.value"
        table-layout="fixed"
        :data-table-key="bindingsCtl.tableKey"
      >
        <template #empty>
          {{ t('bindings.empty') }}
        </template>
      </n-data-table>
    </n-card>

    <target-inventory-card
      v-if="target && kind?.inventory"
      key="inventory"
      :target="target"
      :can-manage="canManage"
      :version="inventoryVersion"
      :bindings="bindings"
      @read="onDeviceRead"
    />

    <n-card
      v-if="target"
      key="push-history"
      :title="t('push.history')"
    >
      <n-alert
        v-if="historyError"
        type="error"
        :show-icon="false"
      >
        {{ historyError }}
      </n-alert>
      <push-jobs-table
        :filter="{ target_id: target.id }"
        :page-size="10"
        @error="(e) => (historyError = e)"
      />
    </n-card>
  </div>

  <push-dialog
    v-model:show="showPush"
    :binding="pushing"
  />

  <target-dialog
    v-if="target"
    v-model:show="showEdit"
    :target="target"
    :kinds="kinds"
    :sites="manageableSites"
    :tenant-names="tenantName"
    @saved="onSaved"
  />
  <credential-dialog
    v-if="target"
    v-model:show="showCredential"
    :target="target"
    :kind="kind"
    @saved="onCredentialSaved"
  />
  <binding-dialog
    v-if="target"
    v-model:show="showBinding"
    :target="target"
    :kind="kind"
    :binding="editingBinding"
    :row-server="editingServer"
    :taken="takenServices"
    :bindings="bindings"
    @saved="onBindingSaved"
    @read="onDialogRead"
  />

  <n-modal
    v-model:show="showUnlock"
    preset="card"
    :title="t('targets.lock.unlockTitle')"
    class="form-modal"
  >
    <n-form @submit.prevent="unlock">
      <n-text
        depth="3"
        class="crx-help note"
      >
        {{ t('targets.lock.unlockIntro') }}
      </n-text>
      <n-alert
        v-if="unlockError"
        type="error"
        :show-icon="false"
        class="gap"
      >
        {{ unlockError }}
      </n-alert>
      <n-form-item
        :label="t('targets.lock.reason')"
        required
      >
        <n-input
          v-model:value="unlockReason"
          type="textarea"
          :maxlength="500"
          :autosize="{ minRows: 2 }"
        />
      </n-form-item>
      <n-space justify="end">
        <action-button @click="showUnlock = false">
          {{ t('common.cancel') }}
        </action-button>
        <n-button
          type="primary"
          attr-type="submit"
          :loading="unlocking"
          :disabled="!unlockReason.trim()"
        >
          {{ t('targets.lock.unlock') }}
        </n-button>
      </n-space>
    </n-form>
  </n-modal>
</template>

<style scoped>
.stack {
  display: flex;
  flex-direction: column;
  gap: var(--space-4);
}

.note {
  display: block;
  margin-top: var(--space-2);
  margin-bottom: var(--space-3);
}

.gap {
  margin-bottom: var(--space-3);
}

.lock-text {
  margin: 0 0 var(--space-2);
}
</style>
