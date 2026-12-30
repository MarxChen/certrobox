<script setup lang="ts">
/**
 * 憑證拓撲圖 (UI v2 WP-4, V2-Q1 B; design v5 憑證關聯圖, Q-08): a read-only canvas of one
 * certificate (certificate → services → devices) or one device (device → services →
 * certificates), opened from the URL (`?certificate=<id>` / `?target=<id>`). With nothing
 * picked it shows every binding the caller can read, from either side (owner request
 * 2026-12-13; the API sends at most 200 and says how many there are). The same data is listed
 * in a table below the canvas for the keyboard, screen readers and printing.
 */
import {
  NAlert,
  NCard,
  NDataTable,
  NEmpty,
  NIcon,
  NRadioButton,
  NRadioGroup,
  NSelect,
  NSpace,
  NTag,
  useMessage,
  type SelectOption,
} from 'naive-ui'
import { ChevronDown, ChevronUp } from '@vicons/tabler'
import { computed, h, nextTick, onBeforeUnmount, ref, watch } from 'vue'
import { useI18n } from 'vue-i18n'
import { RouterLink, useRoute, useRouter } from 'vue-router'

import { certificatesApi } from '@/api/certificates'
import { targetsApi, type Target } from '@/api/targets'
import { topologyApi, type OverviewTopology } from '@/api/topology'
import ActionButton from '@/components/ActionButton.vue'
import CardHeader from '@/components/CardHeader.vue'
import { cellLines } from '@/components/cellLines'
import PageHeader from '@/components/PageHeader.vue'
import StatusBadge from '@/components/StatusBadge.vue'
import type { StatusLevel } from '@/components/status'
import TableColumnSettings from '@/components/table-columns/TableColumnSettings.vue'
import {
  useTableColumns,
  type TableColumnDef,
} from '@/components/table-columns/useTableColumns'
import { tableButton } from '@/components/tableButton'
import { tableAction } from '@/components/TableLink'
import TopologyCanvas from '@/components/topology/TopologyCanvas.vue'
import { useTopologyText } from '@/components/topology/useTopologyText'
import {
  certificateGraph,
  overviewGraph,
  targetGraph,
  viewFromQuery,
  type ServiceRow,
  type TopologyGraph,
  type TopologyView,
} from '@/composables/topology'
import { useApiError } from '@/composables/useApiError'
import { usePushLabels } from '@/composables/usePushLabels'
import { useCanvasFocusStore } from '@/stores/canvasFocus'

const { t } = useI18n()
// Enlarged view (M5 WP-2d follow-up): only the canvas card shows, filling the window.
const focus = useCanvasFocusStore()
watch(
  () => focus.active,
  (on) => {
    if (on) window.scrollTo({ top: 0 })
  },
)
onBeforeUnmount(() => focus.exit())
const route = useRoute()
const router = useRouter()
const message = useMessage()
const describe = useApiError()
const text = useTopologyText()
const pushLabels = usePushLabels()

const selection = computed(() => viewFromQuery(route.query))
const view = computed(() => selection.value.view)

const graph = ref<TopologyGraph | null>(null)
const name = ref('')
/** The overview as last loaded: switching sides redraws it without asking again. */
const overview = ref<OverviewTopology | null>(null)
const truncated = computed(
  () => !selection.value.id && overview.value !== null && overview.value.total > overview.value.limit,
)
const loading = ref(false)
const error = ref<string | null>(null)

/** Legend (DS): valid / normal, urgent expiry, abnormal, rolled back. */
const LEGEND: readonly StatusLevel[] = ['valid', 'urgent', 'critical', 'expired']

// --- pickers ----------------------------------------------------------------------------------

type Option = SelectOption & { label: string; value: string }

const certificateOptions = ref<Option[]>([])
const certificateSearching = ref(false)
const targets = ref<Target[]>([])
const targetOptions = computed<Option[]>(() =>
  targets.value.map((x) => ({ label: x.name, value: x.id })),
)

async function searchCertificates(q: string): Promise<void> {
  certificateSearching.value = true
  try {
    const page = await certificatesApi.list({ q: q.trim() || null }, 'name', 50, 0)
    certificateOptions.value = page.items.map((c) => ({ label: c.name, value: c.id }))
  } catch (e) {
    message.error(describe(e))
  } finally {
    certificateSearching.value = false
  }
}

async function loadTargets(): Promise<void> {
  if (targets.value.length > 0) return
  try {
    targets.value = await targetsApi.list()
  } catch (e) {
    message.error(describe(e))
  }
}

function setView(next: TopologyView): void {
  if (next === view.value) return
  void router.replace({ query: next === 'target' ? { view: 'target' } : {} })
}

/** Picking narrows the canvas to one object; clearing the picker goes back to everything. */
function pick(id: string | null): void {
  if (!id) {
    void router.replace({ query: view.value === 'target' ? { view: 'target' } : {} })
    return
  }
  void router.replace({ query: view.value === 'target' ? { target: id } : { certificate: id } })
}

// --- data -------------------------------------------------------------------------------------

async function load(): Promise<void> {
  const { view: current, id } = selection.value
  graph.value = null
  error.value = null
  name.value = ''
  if (current === 'target') void loadTargets()
  else if (certificateOptions.value.length === 0) void searchCertificates('')
  loading.value = true
  try {
    if (!id) {
      const data = overview.value ?? (await topologyApi.overview())
      if (selection.value.id !== null || selection.value.view !== current) return
      overview.value = data
      graph.value = overviewGraph(data, current)
      return
    }
    overview.value = null // coming back to everything asks again
    if (current === 'certificate') {
      const data = await topologyApi.certificate(id)
      if (selection.value.id !== id) return
      graph.value = certificateGraph(data)
      name.value = data.certificate.name
      if (!certificateOptions.value.some((o) => o.value === id)) {
        certificateOptions.value = [{ label: data.certificate.name, value: id }, ...certificateOptions.value]
      }
    } else {
      const data = await topologyApi.target(id)
      if (selection.value.id !== id) return
      graph.value = targetGraph(data)
      name.value = data.target.name
    }
  } catch (e) {
    error.value = describe(e)
  } finally {
    loading.value = false
  }
}

watch(
  () => [selection.value.view, selection.value.id] as const,
  () => void load(),
  { immediate: true },
)

/** One per certificate of each service card (M5 WP-4q). */
const services = computed<ServiceRow[]>(() =>
  (graph.value?.nodes ?? []).flatMap((n) => n.rows ?? []),
)

// --- list beside the canvas -------------------------------------------------------------------

/**
 * The list starts collapsed (M5 WP-2g G-2) and its title row is the last thing in the window,
 * below the canvas (M5 WP-2h H-1). Opening it keeps the canvas at the height it had, lets the
 * page grow and scrolls the list into view. Not saved: every visit starts collapsed. Printing
 * always shows it.
 */
const listOpen = ref(false)
const listCard = ref<{ $el: HTMLElement } | null>(null)
const canvasCard = ref<{ $el: HTMLElement } | null>(null)
/** The canvas card's height while the list is open (null: it takes what the window leaves). */
const canvasHeight = ref<number | null>(null)
const listExpanded = computed(() => listOpen.value && !focus.active)

function toggleList(): void {
  canvasHeight.value = listOpen.value ? null : (canvasCard.value?.$el.offsetHeight ?? null)
  listOpen.value = !listOpen.value
  if (listOpen.value) {
    void nextTick(() => listCard.value?.$el.scrollIntoView({ behavior: 'smooth', block: 'start' }))
  }
}

/** The row's certificate is one the caller may read (it is drawn as a card, not a name only). */
function certificateReadable(row: ServiceRow): boolean {
  const id = row.binding.certificate_id
  return (graph.value?.nodes ?? []).some((n) => n.kind === 'certificate' && n.certificate?.id === id)
}

/**
 * Narrow the canvas to one certificate or device from the list (M5 WP-2f K-2): the matching side
 * of the view, as a new history entry so Back returns to the previous view, then back to the top.
 */
function filterTo(kind: TopologyView, id: string): void {
  void router.push({ query: kind === 'target' ? { target: id } : { certificate: id } })
  window.scrollTo({ top: 0 })
}

function siteOf({ binding }: ServiceRow): string {
  const target = graph.value?.nodes.find(
    (n) => n.kind === 'target' && n.target?.id === binding.target_id,
  )
  return target?.siteName ?? ''
}

const columns = (): TableColumnDef<ServiceRow>[] => [
  {
    key: 'certificate',
    title: t('topology.list.certificate'),
    defaultVisible: true,
    defaultWidth: 220,
    ellipsis: true,
    // A name narrows the canvas to that object; the details pages are in the actions column
    // (M5 WP-2f K-2, owner's choice 2026-12-21; other tables still open the details).
    render: (row) => {
      const b = row.binding
      return certificateReadable(row)
        ? tableAction(b.certificate_name, () => filterTo('certificate', b.certificate_id))
        : b.certificate_name
    },
  },
  {
    key: 'target',
    title: t('topology.list.target'),
    defaultVisible: true,
    defaultWidth: 180,
    ellipsis: true,
    render: ({ binding: b }) =>
      tableAction(b.target_name, () => filterTo('target', b.target_id)),
  },
  {
    key: 'service',
    title: t('topology.list.service'),
    defaultVisible: true,
    // Room for a virtual server's name with its VDOM.
    defaultWidth: services.value.some((row) => row.server !== null) ? 220 : 120,
    render: (row) => cellLines(pushLabels.rowLines(row)),
  },
  {
    key: 'site',
    title: t('topology.list.site'),
    defaultVisible: true,
    defaultWidth: 120,
    ellipsis: true,
    render: (row) => siteOf(row),
  },
  {
    key: 'last_push',
    title: t('topology.list.lastPush'),
    defaultVisible: true,
    defaultWidth: 200,
    render: (row) => {
      const job = row.binding.last_job
      const badge = h(StatusBadge, { status: row.pushLevel, label: text.lastPush(row) })
      return job
        ? h(RouterLink, { to: { name: 'push-job-detail', params: { id: job.id } } }, () => badge)
        : badge
    },
  },
  {
    key: 'version',
    title: t('topology.list.version'),
    defaultVisible: true,
    defaultWidth: 120,
    ellipsis: true,
    render: (row) => text.versionText(row),
  },
  {
    key: 'check',
    title: t('topology.list.check'),
    defaultVisible: true,
    defaultWidth: 140,
    ellipsis: true,
    render: (row) => text.checkText(row),
  },
  {
    key: 'actions',
    title: t('common.actions'),
    defaultVisible: true,
    defaultWidth: 200,
    pin: 'end',
    className: 'crx-nowrap',
    render: (row) => {
      const b = row.binding
      return h(NSpace, { size: 4, wrap: false }, () => [
        certificateReadable(row)
          ? tableButton(
              t('topology.list.certificateDetail'),
              () => void router.push({ name: 'certificate-detail', params: { id: b.certificate_id } }),
              { ariaLabel: t('topology.list.certificateDetailOf', { name: b.certificate_name }) },
            )
          : null,
        tableButton(
          t('topology.list.targetDetail'),
          () => void router.push({ name: 'target-detail', params: { id: b.target_id } }),
          { ariaLabel: t('topology.list.targetDetailOf', { name: b.target_name }) },
        ),
      ])
    },
  },
]

const columnsCtl = useTableColumns<ServiceRow>('topology_bindings', columns, (e) =>
  message.error(t('preferences.saveFailed', { error: describe(e) })),
)
</script>

<template>
  <div>
    <!--
      The page header, notices, canvas and the list's title row fill the window (M5 WP-2g G-2,
      WP-2h H-1); an opened list runs on below.
    -->
    <div
      class="topology-screen"
      :class="{ 'topology-screen--list-open': listExpanded }"
    >
      <page-header
        v-show="!focus.active"
        :title="t('topology.title')"
      >
        <n-radio-group
          :value="view"
          :aria-label="t('topology.viewLabel')"
          @update:value="setView"
        >
          <n-radio-button value="certificate">
            {{ t('topology.viewCertificate') }}
          </n-radio-button>
          <n-radio-button value="target">
            {{ t('topology.viewTarget') }}
          </n-radio-button>
        </n-radio-group>
        <label
          class="picker-label"
          for="topology-picker"
        >{{ view === 'target' ? t('topology.pickTarget') : t('topology.pickCertificate') }}</label>
        <n-select
          v-if="view === 'certificate'"
          :key="'certificate'"
          :input-props="{ id: 'topology-picker' }"
          class="picker"
          :value="selection.id"
          :options="certificateOptions"
          :loading="certificateSearching"
          :placeholder="t('topology.certificatePlaceholder')"
          filterable
          remote
          clearable
          @search="searchCertificates"
          @update:value="pick"
        />
        <n-select
          v-else
          :key="'target'"
          :input-props="{ id: 'topology-picker' }"
          class="picker"
          :value="selection.id"
          :options="targetOptions"
          :placeholder="t('topology.targetPlaceholder')"
          filterable
          clearable
          @update:value="pick"
        />
      </page-header>

      <n-alert
        v-if="error"
        type="error"
        :show-icon="false"
        class="gap"
      >
        {{ error }}
      </n-alert>

      <n-alert
        v-if="truncated && overview"
        type="warning"
        :show-icon="false"
        class="gap"
      >
        {{ t('topology.truncated', { shown: overview.limit, total: overview.total }) }}
      </n-alert>

      <n-card v-if="graph && graph.nodes.length === 0 && !selection.id">
        <n-empty :description="t('topology.noBindings')" />
      </n-card>

      <template v-else-if="graph">
        <n-card
          ref="canvasCard"
          class="topology-card"
          content-class="topology-content"
          :style="listExpanded && canvasHeight ? { height: `${canvasHeight}px` } : undefined"
        >
          <template #header>
            <card-header :title="selection.id ? t('topology.cardTitle', { name }) : t('topology.overviewTitle')">
              <n-tag
                size="small"
                :bordered="false"
                round
              >
                {{ view === 'target' ? t('topology.readOnlyTarget') : t('topology.readOnlyCertificate') }}
              </n-tag>
              <span
                class="legend"
                :aria-label="t('topology.legendLabel')"
              >
                <status-badge
                  v-for="level in LEGEND"
                  :key="level"
                  :status="level"
                  :label="t(`topology.legend.${level}`)"
                />
              </span>
            </card-header>
          </template>
          <topology-canvas
            :graph="graph"
            fill
          />
        </n-card>
      </template>

      <n-card
        v-if="graph && !(graph.nodes.length === 0 && !selection.id)"
        v-show="!focus.active"
        ref="listCard"
        class="gap-top topology-list"
      >
        <template #header>
          <card-header :title="t('topology.list.titleCount', { n: services.length })">
            <action-button
              tone="ink"
              size="small"
              class="crx-no-print"
              :aria-expanded="listOpen"
              aria-controls="topology-list-body"
              data-testid="topology-list-toggle"
              @click="toggleList"
            >
              <template #icon>
                <n-icon :component="listOpen ? ChevronUp : ChevronDown" />
              </template>
              {{ listOpen ? t('topology.list.collapse') : t('topology.list.expand') }}
            </action-button>
          </card-header>
        </template>
        <div
          v-show="listOpen"
          id="topology-list-body"
          class="topology-list-body"
        >
          <div class="crx-table-tools crx-no-print">
            <table-column-settings :controller="columnsCtl" />
          </div>
          <n-data-table
            size="small"
            :single-line="true"
            :columns="columnsCtl.tableColumns.value"
            :data="services"
            :loading="loading"
            :row-key="(row: ServiceRow) => row.key"
            :scroll-x="columnsCtl.scrollX.value"
            table-layout="fixed"
            :data-table-key="columnsCtl.tableKey"
          >
            <template #empty>
              {{ t('topology.empty') }}
            </template>
          </n-data-table>
        </div>
      </n-card>
    </div>
  </div>
</template>

<style scoped>
/* The canvas runs to the card's edges (DS: its bottom corners are the card's). */
.topology-card :deep(.topology-content) {
  padding: 0;
}

/*
 * The page header, notices, canvas card and the collapsed list's title row fill the window below
 * the floating top bar (gutter, top bar, gutter above the content; gutter below it) and the
 * canvas takes what is left (M5 WP-2g G-2, WP-2h H-1; before, only the enlarged view did). The
 * enlarged view hides the page header and the list, so the canvas grows by their height. An
 * opened list lets the page grow; the canvas keeps the height it had (set in toggleList).
 */
.topology-screen {
  display: flex;
  flex-direction: column;
  height: calc(100dvh - var(--header-height) - 3 * var(--page-gutter));
  min-height: 520px;
}

.topology-screen--list-open {
  height: auto;
}

.topology-screen--list-open .topology-card {
  flex: none;
}

.topology-list {
  flex: none;
}

.topology-card {
  display: flex;
  flex: 1;
  flex-direction: column;
  min-height: 360px;
}

.topology-card :deep(.topology-content) {
  display: flex;
  flex: 1;
  flex-direction: column;
  min-height: 0;
}

/* Printing shows the list (the canvas is not printed) whether or not it is expanded. */
@media print {
  .topology-screen {
    height: auto;
    min-height: 0;
  }

  .topology-list-body {
    display: block !important;
  }
}

.picker-label {
  color: var(--ink-muted);
}

.picker {
  width: 320px;
  max-width: 100%;
}

.legend {
  display: inline-flex;
  flex-wrap: wrap;
  gap: var(--space-2);
}

.gap {
  margin-bottom: var(--space-4);
}

.gap-top {
  margin-top: var(--space-4);
}
</style>
