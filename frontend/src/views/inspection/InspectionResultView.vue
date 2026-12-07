<script setup lang="ts">
/**
 * An inspection result (M3 WP-6a; 02 section 5.4). While queued or running the page refreshes
 * every 2 seconds, for at most 3 minutes (M3-Q27). Done: the verdict banner with the target,
 * the time and each platform's badge; the addresses (a summary and one tab per IP, M3-Q26);
 * per address the sections of InspectionAddress. Export: the JSON report, or the browser's
 * print dialog in the light theme for a PDF (M3-Q08).
 */
import {
  NAlert,
  NCard,
  NDataTable,
  NDivider,
  NSpace,
  NSpin,
  NTabPane,
  NTabs,
  useMessage,
} from 'naive-ui'
import { computed, h, onMounted, ref, watch, type VNodeChild } from 'vue'
import { useI18n } from 'vue-i18n'
import { useRouter } from 'vue-router'

import {
  inspectionsApi,
  type AddressReport,
  type InspectionDetail,
} from '@/api/inspections'
import ActionButton from '@/components/ActionButton.vue'
import InspectionAddress from '@/components/inspection/InspectionAddress.vue'
import StatusBadge from '@/components/StatusBadge.vue'
import TableColumnSettings from '@/components/table-columns/TableColumnSettings.vue'
import {
  useTableColumns,
  type TableColumnDef,
} from '@/components/table-columns/useTableColumns'
import { shortHex } from '@/composables/certificateList'
import {
  RESULT_POLL_LIMIT_MS,
  VERDICT_BADGE,
  bannerPlatforms,
  exportJson,
  firstAddress,
  isPending,
  leafOf,
  platformMark,
  resultBadge,
  usePoller,
} from '@/composables/inspections'
import { useInspectionText } from '@/composables/inspectionText'
import { useApiError } from '@/composables/useApiError'
import { useLabels } from '@/composables/useLabels'
import { useAuthStore } from '@/stores/auth'
import { usePreferencesStore } from '@/stores/preferences'

const props = defineProps<{ id: string }>()

const { t } = useI18n()
const router = useRouter()
const message = useMessage()
const auth = useAuthStore()
const prefs = usePreferencesStore()
const describe = useApiError()
const labels = useLabels()
const text = useInspectionText()

const detail = ref<InspectionDetail | null>(null)
const loading = ref(true)
const error = ref<string | null>(null)
const selected = ref('0')

const report = computed(() => (detail.value?.status === 'done' ? detail.value.report : null))
const addresses = computed(() => report.value?.addresses ?? [])
const multiple = computed(() => addresses.value.length > 1)
const current = computed<AddressReport | null>(
  () => addresses.value[Number(selected.value)] ?? addresses.value[0] ?? null,
)
const badge = computed(() => (detail.value ? resultBadge(detail.value) : null))
const leaves = computed(() => new Set(addresses.value.map(leafOf).filter((x) => x !== null)))

const targetText = computed(() => {
  const d = detail.value
  if (!d) return ''
  const r = d.report
  if (d.kind === 'online') {
    if (r?.host) return r.port && r.port !== 443 ? `${r.host}:${r.port}` : r.host
    return d.target ?? ''
  }
  if (d.leaf_name) return d.leaf_name
  return d.kind === 'file' ? t('inspection.targetFile') : t('inspection.targetVersion')
})

async function step(): Promise<boolean> {
  try {
    detail.value = await inspectionsApi.get(props.id)
    error.value = null
  } catch (e) {
    error.value = describe(e)
    return false
  } finally {
    loading.value = false
  }
  return isPending(detail.value.status)
}

const poller = usePoller(step, undefined, RESULT_POLL_LIMIT_MS)

watch(report, (r) => {
  if (r) selected.value = String(firstAddress(r))
})

function inspectAgain(): void {
  const d = detail.value
  if (!d) return
  const again =
    d.kind === 'online' && d.target
      ? inspectionsApi.online([d.target], { tenant_id: d.tenant_id, site_id: d.site_id })
      : d.kind === 'version' && d.certificate_id && d.version_id
        ? inspectionsApi.version(d.certificate_id, d.version_id, d.site_id)
        : null
  if (!again) return
  again
    .then((batch) => {
      const first = batch.items[0]
      if (first) void router.push({ name: 'inspection-result', params: { id: first.id } })
    })
    .catch((e: unknown) => message.error(describe(e)))
}

const canAgain = computed(
  () => !!detail.value && detail.value.kind !== 'file' && auth.canAny('inspect.run'),
)

function openCertificate(): void {
  const id = detail.value?.certificate_id
  if (id) void router.push({ name: 'certificate-detail', params: { id } })
}

function print(): void {
  void prefs.printInLightTheme()
}

// --- addresses table -------------------------------------------------------------------------

interface AddressRow {
  index: number
  address: AddressReport
}

const addressRows = computed<AddressRow[]>(() =>
  addresses.value.map((address, index) => ({ index, address })),
)

function leafCell(row: AddressRow): VNodeChild {
  const leaf = leafOf(row.address)
  if (!leaf) return h('span', { class: 'crx-muted' }, t('common.none'))
  const children: VNodeChild[] = [h('span', { class: 'crx-mono' }, shortHex(leaf))]
  if (leaves.value.size > 1) {
    children.push(h(StatusBadge, { status: 'soon', label: t('inspection.leafDiffers') }))
  }
  return h('span', { class: 'leaf' }, children)
}

const addressColumns = (): TableColumnDef<AddressRow>[] => [
  {
    key: 'ip',
    title: t('inspection.addressColumns.ip'),
    defaultVisible: true,
    defaultWidth: 220,
    pin: 'start',
    ellipsis: true,
    render: (row) => h('span', { class: 'crx-mono' }, row.address.ip ?? ''),
  },
  {
    key: 'result',
    title: t('inspection.addressColumns.result'),
    defaultVisible: true,
    defaultWidth: 160,
    ellipsis: true,
    render: (row) => text.probeResult(row.address.probe_result),
  },
  {
    key: 'tls',
    title: t('inspection.addressColumns.tls'),
    defaultVisible: true,
    defaultWidth: 100,
    className: 'crx-nowrap',
    render: (row) => row.address.tls_version ?? t('common.none'),
  },
  {
    key: 'verdict',
    title: t('inspection.addressColumns.verdict'),
    defaultVisible: true,
    defaultWidth: 110,
    className: 'crx-nowrap',
    render: (row) =>
      h(StatusBadge, {
        status: VERDICT_BADGE[row.address.verdict],
        label: t(`inspection.verdicts.${row.address.verdict}`),
      }),
  },
  {
    key: 'leaf',
    title: t('inspection.addressColumns.leaf'),
    defaultVisible: true,
    defaultWidth: 280,
    render: leafCell,
  },
]

const addressCtl = useTableColumns<AddressRow>('inspection_addresses', addressColumns, (e) =>
  message.error(t('preferences.saveFailed', { error: describe(e) })),
)

onMounted(() => poller.start())
</script>

<template>
  <n-card :title="t('inspection.resultTitle')">
    <template #header-extra>
      <n-space
        class="crx-no-print"
        :size="8"
      >
        <action-button
          v-if="detail?.kind === 'version' && detail.certificate_id"
          @click="openCertificate"
        >
          {{ t('inspection.openCertificate') }}
        </action-button>
        <action-button
          v-if="canAgain && detail && !isPending(detail.status)"
          @click="inspectAgain"
        >
          {{ t('inspection.inspectAgain') }}
        </action-button>
        <template v-if="report && detail">
          <action-button @click="exportJson(detail)">
            {{ t('inspection.exportJson') }}
          </action-button>
          <action-button @click="print">
            {{ t('inspection.print') }}
          </action-button>
        </template>
      </n-space>
    </template>

    <n-spin :show="loading">
      <n-alert
        v-if="error"
        type="error"
        :show-icon="false"
        class="gap"
      >
        {{ error }}
      </n-alert>

      <template v-if="detail">
        <!-- 1. Verdict banner -->
        <div
          class="banner crx-print-block"
          :class="badge ? `banner--${badge.level}` : ''"
          data-testid="verdict-banner"
        >
          <div class="banner-head">
            <status-badge
              v-if="badge"
              :status="badge.level"
              :label="t(`inspection.${badge.key}`)"
            />
            <span class="banner-target crx-mono">{{ targetText }}</span>
            <span
              v-if="current?.ip && multiple === false"
              class="crx-mono crx-muted"
            >{{ t('inspection.banner.ip', { ip: current.ip }) }}</span>
          </div>
          <div class="banner-meta crx-muted">
            <span>{{ t(`inspection.kinds.${detail.kind}`) }}</span>
            <span v-if="report?.sni && report.sni !== report.host">
              {{ t('inspection.banner.sni') }} {{ report.sni }}
            </span>
            <span v-if="current?.tls_version">
              {{ t('inspection.banner.tls') }} {{ current.tls_version }}
            </span>
            <span>
              {{ t('inspection.banner.checkedAt') }}
              {{ labels.dateTime(report?.checked_at ?? detail.finished_at ?? detail.created_at) }}
            </span>
          </div>
          <div
            v-if="report && bannerPlatforms(report).length"
            class="banner-platforms"
          >
            <span
              v-for="p in bannerPlatforms(report)"
              :key="p.platform"
              class="platform"
              :class="`platform--${p.result}`"
              :data-platform="p.platform"
            >
              {{ text.platform(p.platform) }} {{ platformMark(p) }}
            </span>
          </div>
        </div>

        <n-alert
          v-if="isPending(detail.status) && !poller.expired.value"
          type="info"
          :show-icon="false"
          class="gap"
        >
          {{ t('inspection.pending') }}
        </n-alert>
        <n-alert
          v-else-if="isPending(detail.status)"
          type="warning"
          :show-icon="false"
          class="gap"
        >
          <n-space
            align="center"
            justify="space-between"
          >
            <span>{{ t('inspection.stillRunning') }}</span>
            <action-button @click="poller.start()">
              {{ t('inspection.refresh') }}
            </action-button>
          </n-space>
        </n-alert>
        <n-alert
          v-else-if="detail.status === 'failed'"
          type="error"
          :title="t('inspection.failedTitle')"
          class="gap"
        >
          {{ text.failure(detail.error_code) }}
        </n-alert>

        <template v-if="report">
          <!-- Findings about the target as a whole when no address has any (DNS failed). -->
          <ul
            v-if="addresses.length === 0"
            class="target-findings"
          >
            <li
              v-for="(f, i) in report.findings"
              :key="`${f.code}-${i}`"
            >
              {{ text.finding(f, new Map()) }}
            </li>
          </ul>

          <template v-if="multiple">
            <n-divider title-placement="left">
              {{ t('inspection.sections.addresses') }}
            </n-divider>
            <div class="crx-table-tools crx-no-print">
              <table-column-settings :controller="addressCtl" />
            </div>
            <n-data-table
              size="small"
              :single-line="true"
              :columns="addressCtl.tableColumns.value"
              :data="addressRows"
              :row-key="(row: AddressRow) => String(row.index)"
              :scroll-x="addressCtl.scrollX.value"
              table-layout="fixed"
              :data-table-key="addressCtl.tableKey"
            />
            <n-tabs
              v-model:value="selected"
              type="line"
              class="address-tabs"
            >
              <n-tab-pane
                v-for="(address, i) in addresses"
                :key="i"
                :name="String(i)"
                :tab="address.ip ?? String(i + 1)"
                display-directive="if"
              >
                <inspection-address
                  :result-id="detail.id"
                  :report="report"
                  :address="address"
                />
              </n-tab-pane>
            </n-tabs>
          </template>
          <inspection-address
            v-else-if="current"
            :result-id="detail.id"
            :report="report"
            :address="current"
          />
        </template>
      </template>
    </n-spin>
  </n-card>
</template>

<style scoped>
.gap {
  margin-bottom: 12px;
}

.banner {
  margin-bottom: var(--space-4);
  padding: var(--space-4);
  border: 1px solid var(--hairline);
  border-left-width: 4px;
  border-radius: var(--radius-lg);
  background: var(--bg-100);
}

.banner--valid {
  border-left-color: var(--status-valid);
}

.banner--soon {
  border-left-color: var(--status-soon);
}

.banner--critical {
  border-left-color: var(--status-critical);
}

.banner--running {
  border-left-color: var(--status-running);
}

.banner-head {
  display: flex;
  flex-wrap: wrap;
  align-items: center;
  gap: var(--space-3);
}

.banner-target {
  font-size: var(--type-subtitle-size);
  line-height: var(--type-subtitle-line);
  font-weight: var(--type-subtitle-weight);
  overflow-wrap: anywhere;
}

.banner-meta {
  display: flex;
  flex-wrap: wrap;
  gap: var(--space-4);
  margin-top: var(--space-2);
}

.banner-platforms {
  display: flex;
  flex-wrap: wrap;
  gap: var(--space-2);
  margin-top: var(--space-3);
}

.platform {
  padding: 0 var(--space-2);
  border: 1px solid var(--hairline);
  border-radius: var(--radius-sm);
  font-size: var(--type-badge-size);
  line-height: var(--type-badge-line);
  font-weight: var(--type-badge-weight);
}

.platform--trusted {
  color: var(--status-valid);
  border-color: var(--status-valid);
}

.platform--untrusted {
  color: var(--status-critical);
  border-color: var(--status-critical);
}

.platform--not_checked {
  color: var(--ink-muted);
}

.address-tabs {
  margin-top: var(--space-3);
}

.target-findings {
  margin: 0 0 var(--space-3);
}

:deep(.leaf) {
  display: inline-flex;
  align-items: center;
  gap: var(--space-2);
}
</style>
