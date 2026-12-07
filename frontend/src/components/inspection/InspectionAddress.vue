<script setup lang="ts">
/**
 * One address of a result (02 section 5.4 items 2–5, plus the replacement policies of WP-5):
 * TLS versions and the server type for online checks, the certificates sent with "目前 → 應在",
 * the chain graph beside each platform's path, problems with their fixes and the fullchain
 * download. A file or a library version is one address without a connection.
 */
import { NDataTable, NDivider, NTag, NText, useMessage } from 'naive-ui'
import { computed, h, type VNodeChild } from 'vue'
import { useI18n } from 'vue-i18n'

import type { AddressReport, InspectionReport } from '@/api/inspections'
import { inspectionsApi } from '@/api/inspections'
import ActionButton from '@/components/ActionButton.vue'
import StatusBadge from '@/components/StatusBadge.vue'
import TableColumnSettings from '@/components/table-columns/TableColumnSettings.vue'
import {
  useTableColumns,
  type TableColumnDef,
} from '@/components/table-columns/useTableColumns'
import { colonHex } from '@/composables/certificateList'
import {
  SEVERITY_BADGE,
  addressFindings,
  certIndex,
  chainLayers,
  commonName,
  hasProbe,
  platformMark,
  platformPaths,
  sentRows,
  type SentRow,
} from '@/composables/inspections'
import { useInspectionText } from '@/composables/inspectionText'
import { useApiError } from '@/composables/useApiError'
import { useLabels } from '@/composables/useLabels'

import ChainGraph from './ChainGraph.vue'

const PROTOCOLS = ['tls1_0', 'tls1_1', 'tls1_2', 'tls1_3'] as const
const SPECIFIC_STEPS = new Set([
  'nginx',
  'apache',
  'iis',
  'fortigate',
  'fortigate_sslvpn',
  'paloalto',
  'paloalto_globalprotect',
  'f5_bigip',
  'proxmox_ve',
])

const props = defineProps<{
  resultId: string
  report: InspectionReport
  address: AddressReport
}>()

const { t } = useI18n()
const message = useMessage()
const describe = useApiError()
const labels = useLabels()
const text = useInspectionText()

const online = computed(() => hasProbe(props.address))
const index = computed(() => certIndex(props.address))
const layers = computed(() => chainLayers(props.address))
const paths = computed(() => platformPaths(props.address))
const rows = computed(() => sentRows(props.address))
const findings = computed(() => addressFindings(props.report, props.address))
const hasChain = computed(() => props.address.expected_chain.length > 0)
const describeFinding = (f: Parameters<typeof text.finding>[0]) => text.finding(f, index.value)

const protocols = computed(() =>
  PROTOCOLS.map((name) => ({ name, support: props.address.protocols?.[name] ?? null })).filter(
    (p) => p.support !== null,
  ),
)
/** Connected but nothing recorded: a result stored before WP-6a. */
const tlsRecorded = computed(() => !!props.address.tls_version || protocols.value.length > 0)
const showTls = computed(() => props.address.probe_result === 'ok' || tlsRecorded.value)

const server = computed(() => props.address.server)
const specificStep = computed(() =>
  server.value && SPECIFIC_STEPS.has(server.value.type)
    ? t(`inspection.server.specific.${server.value.type}`)
    : null,
)

async function downloadFullchain(): Promise<void> {
  const host = props.report.host ?? 'inspection'
  try {
    await inspectionsApi.fullchain(props.resultId, props.address.ip, `${host}.pem`)
  } catch (e) {
    message.error(describe(e))
  }
}

// --- sent certificates table -----------------------------------------------------------------

function moveCell(row: SentRow): VNodeChild {
  const target = row.expected === null ? t('inspection.sent.notOnChain') : String(row.expected)
  return h('span', { class: row.moved ? 'moved crx-num' : 'crx-num' }, `${row.position} → ${target}`)
}

function judgementCell(row: SentRow): VNodeChild {
  const children: VNodeChild[] = [h('span', t(`inspection.roles.${row.role}`))]
  if (row.worst) {
    children.push(
      h(StatusBadge, {
        status: SEVERITY_BADGE[row.worst],
        label: t(`inspection.severities.${row.worst}`),
        value: row.findings.length,
      }),
    )
  }
  return h('span', { class: 'judgement' }, children)
}

function nameCell(value: string | undefined): VNodeChild {
  return value === undefined ? h('span', { class: 'crx-muted' }, t('common.none')) : commonName(value)
}

const columnDefs = (): TableColumnDef<SentRow>[] => [
  {
    key: 'move',
    title: t('inspection.sent.move'),
    defaultVisible: true,
    defaultWidth: 120,
    pin: 'start',
    className: 'crx-nowrap',
    render: moveCell,
  },
  {
    key: 'judgement',
    title: t('inspection.sent.judgement'),
    defaultVisible: true,
    defaultWidth: 200,
    render: judgementCell,
  },
  {
    key: 'subject',
    title: t('inspection.sent.subject'),
    defaultVisible: true,
    defaultWidth: 220,
    ellipsis: true,
    render: (row) => nameCell(row.cert?.subject),
  },
  {
    key: 'issuer',
    title: t('inspection.sent.issuer'),
    defaultVisible: true,
    defaultWidth: 220,
    ellipsis: true,
    render: (row) => nameCell(row.cert?.issuer),
  },
  {
    key: 'not_before',
    title: t('inspection.sent.notBefore'),
    defaultVisible: true,
    defaultWidth: 120,
    className: 'crx-nowrap',
    render: (row) => labels.date(row.cert?.not_before),
  },
  {
    key: 'not_after',
    title: t('inspection.sent.notAfter'),
    defaultVisible: true,
    defaultWidth: 120,
    className: 'crx-nowrap',
    render: (row) => labels.date(row.cert?.not_after),
  },
  {
    key: 'serial',
    title: t('inspection.sent.serial'),
    defaultVisible: true,
    defaultWidth: 220,
    ellipsis: true,
    render: (row) => h('span', { class: 'crx-mono' }, row.cert ? colonHex(row.cert.serial) : ''),
  },
]

const columnsCtl = useTableColumns<SentRow>('inspection_sent', columnDefs, (e) =>
  message.error(t('preferences.saveFailed', { error: describe(e) })),
)
</script>

<template>
  <div class="address">
    <template v-if="online">
      <section
        v-if="showTls"
        class="crx-print-block"
      >
        <n-divider title-placement="left">
          {{ t('inspection.sections.tls') }}
        </n-divider>
        <n-text
          v-if="!tlsRecorded"
          depth="3"
        >
          {{ t('inspection.tls.notRecorded') }}
        </n-text>
        <div
          v-else
          class="tags"
        >
          <span>{{
            t('inspection.tls.negotiated', { version: address.tls_version ?? t('common.none') })
          }}</span>
          <n-tag
            v-for="p in protocols"
            :key="p.name"
            size="small"
            :bordered="false"
            :data-support="p.support"
          >
            {{ t(`inspection.tls.versions.${p.name}`) }} {{ t(`inspection.tls.support.${p.support}`) }}
          </n-tag>
        </div>
      </section>

      <section
        v-if="server"
        class="crx-print-block"
      >
        <n-divider title-placement="left">
          {{ t('inspection.sections.server') }}
        </n-divider>
        <div class="server">
          <strong>{{ text.serverType(server.type) }}</strong>
          <n-text
            v-if="server.evidence"
            depth="3"
          >
            {{ t(`inspection.server.evidence.${server.evidence}`) }}
          </n-text>
        </div>
        <div
          v-if="hasChain"
          class="steps"
        >
          <div class="steps-title">
            {{ t('inspection.server.steps') }}
          </div>
          <ol>
            <li>{{ t('inspection.server.generic1') }}</li>
            <li>{{ t('inspection.server.generic2') }}</li>
            <li>{{ t('inspection.server.generic3') }}</li>
          </ol>
          <p v-if="specificStep">
            {{ specificStep }}
          </p>
        </div>
      </section>
    </template>

    <section v-if="rows.length">
      <n-divider title-placement="left">
        {{ online ? t('inspection.sections.sent') : t('inspection.sections.sentFile') }}
      </n-divider>
      <div class="crx-table-tools crx-no-print">
        <table-column-settings :controller="columnsCtl" />
      </div>
      <n-data-table
        size="small"
        :single-line="true"
        :columns="columnsCtl.tableColumns.value"
        :data="rows"
        :row-key="(row: SentRow) => `${row.position}`"
        :scroll-x="columnsCtl.scrollX.value"
        table-layout="fixed"
        :data-table-key="columnsCtl.tableKey"
      />
    </section>

    <section v-if="hasChain">
      <n-divider title-placement="left">
        {{ t('inspection.sections.chain') }}
      </n-divider>
      <div class="chain-grid">
        <chain-graph
          :layers="layers"
          :sources="online ? 'sources' : 'fileSources'"
          :describe="describeFinding"
        />
        <div class="paths crx-print-block">
          <div class="paths-title">
            {{ t('inspection.sections.paths') }}
          </div>
          <div
            v-for="p in paths"
            :key="p.result.platform"
            class="path"
            :data-platform="p.result.platform"
          >
            <div class="path-head">
              <span>{{ platformMark(p.result) }} {{ text.platform(p.result.platform) }}</span>
              <status-badge
                :status="
                  p.result.result === 'trusted'
                    ? 'valid'
                    : p.result.result === 'untrusted'
                      ? 'critical'
                      : 'unknown'
                "
                :label="t(`inspection.platformResults.${p.result.result}`)"
              />
            </div>
            <div
              v-if="p.names.length"
              class="crx-muted path-names"
            >
              {{ p.names.join(' → ') }}
            </div>
            <div
              v-else-if="p.result.result !== 'not_checked'"
              class="crx-muted"
            >
              {{ t('inspection.noPath') }}
            </div>
            <ul
              v-if="p.result.reasons.length"
              class="reasons"
            >
              <li
                v-for="(r, i) in p.result.reasons"
                :key="`${r.code}-${i}`"
              >
                {{ text.platformReason(r.code) }}
              </li>
            </ul>
          </div>
        </div>
      </div>
    </section>

    <section class="crx-print-block">
      <n-divider title-placement="left">
        {{ t('inspection.sections.findings') }}
      </n-divider>
      <n-text
        v-if="findings.length === 0"
        depth="3"
      >
        {{ t('inspection.noFindings') }}
      </n-text>
      <ul
        v-else
        class="findings"
      >
        <li
          v-for="(f, i) in findings"
          :key="`${f.code}-${i}`"
          :data-code="f.code"
        >
          <status-badge
            :status="SEVERITY_BADGE[f.severity]"
            :label="t(`inspection.severities.${f.severity}`)"
          />
          <div>
            <div>{{ describeFinding(f) }}</div>
            <div
              v-if="text.advice(f)"
              class="crx-muted advice"
            >
              {{ text.advice(f) }}
            </div>
          </div>
        </li>
      </ul>
      <div
        v-if="hasChain"
        class="fullchain crx-no-print"
      >
        <action-button @click="downloadFullchain">
          {{ t('inspection.downloadFullchain') }}
        </action-button>
        <n-text depth="3">
          {{ t('inspection.fullchainHint') }}
        </n-text>
      </div>
    </section>

    <section
      v-if="hasChain"
      class="crx-print-block"
    >
      <n-divider title-placement="left">
        {{ t('inspection.sections.policies') }}
      </n-divider>
      <n-text
        v-if="address.policies.length === 0"
        depth="3"
      >
        {{ t('inspection.policies.none') }}
      </n-text>
      <template v-else>
        <ul class="policies">
          <li
            v-for="p in address.policies"
            :key="p.policy_id"
          >
            <status-badge
              :status="p.status === 'done' ? 'valid' : 'urgent'"
              :label="t(`inspection.policies.statuses.${p.status}`)"
            />
            <span>{{ p.name }}</span>
            <span
              v-if="p.reasons.length"
              class="crx-muted"
            >{{ p.reasons.map(text.policyReason).join(t('common.listSeparator')) }}</span>
          </li>
        </ul>
        <n-text
          depth="3"
          class="crx-help"
        >
          {{ t('inspection.policies.hint') }}
        </n-text>
      </template>
    </section>
  </div>
</template>

<style scoped>
.address {
  display: flex;
  flex-direction: column;
}

.tags {
  display: flex;
  flex-wrap: wrap;
  align-items: center;
  gap: var(--space-2);
}

.server {
  display: flex;
  flex-wrap: wrap;
  align-items: baseline;
  gap: var(--space-3);
}

.steps {
  margin-top: var(--space-2);
}

.steps-title,
.paths-title {
  font-weight: var(--type-subtitle-weight);
  margin-bottom: var(--space-1);
}

.steps ol {
  margin: 0;
  padding-left: var(--space-5);
}

.steps p {
  margin: var(--space-2) 0 0;
}

.chain-grid {
  display: grid;
  grid-template-columns: minmax(0, 3fr) minmax(0, 2fr);
  gap: var(--space-5);
  align-items: start;
}

@media (max-width: 960px) {
  .chain-grid {
    grid-template-columns: minmax(0, 1fr);
  }
}

.path {
  padding: var(--space-2) 0;
  border-bottom: 1px solid var(--hairline);
}

.path-head {
  display: flex;
  align-items: center;
  justify-content: space-between;
  gap: var(--space-2);
}

.path-names {
  font-size: var(--type-caption-size);
  overflow-wrap: anywhere;
}

.reasons {
  margin: var(--space-1) 0 0;
  padding-left: var(--space-5);
  font-size: var(--type-caption-size);
}

.findings,
.policies {
  list-style: none;
  margin: 0;
  padding: 0;
  display: flex;
  flex-direction: column;
  gap: var(--space-2);
}

.findings li,
.policies li {
  display: flex;
  align-items: flex-start;
  flex-wrap: wrap;
  gap: var(--space-2);
}

.advice {
  font-size: var(--type-caption-size);
}

.fullchain {
  display: flex;
  flex-wrap: wrap;
  align-items: center;
  gap: var(--space-3);
  margin-top: var(--space-3);
}

.policies + .crx-help {
  display: block;
  margin-top: var(--space-2);
}

:deep(.moved) {
  color: var(--status-soon);
  font-weight: 600;
}

:deep(.judgement) {
  display: inline-flex;
  align-items: center;
  gap: var(--space-2);
}
</style>
