<script setup lang="ts">
/**
 * One card on the topology canvas (DS TopologyCanvas.md, `.crx-node`): icon, status badge, name
 * (certificate and device: a menu with "view in the topology" and "details page", M5 WP-2g;
 * service: a link to its last push) and a one-line caption; a certificate adds its expiry
 * countdown. Handles on both sides carry the lines and are not drawn.
 */
import { Certificate, Plug, Server } from '@vicons/tabler'
import { Handle, Position } from '@xyflow/vue'
import { NDropdown, NIcon, NTag, type DropdownOption } from 'naive-ui'
import { computed } from 'vue'
import { useI18n } from 'vue-i18n'
import { useRoute, useRouter, type RouteLocationRaw } from 'vue-router'

import StatusBadge from '@/components/StatusBadge.vue'
import { useTopologyText } from '@/components/topology/useTopologyText'
import type { TopologyNode } from '@/composables/topology'

const props = defineProps<{
  node: TopologyNode
  selected: boolean
}>()

const text = useTopologyText()
const { t } = useI18n()

const icon = computed(
  () => ({ certificate: Certificate, service: Plug, target: Server })[props.node.kind],
)

const usage = computed(() => text.usage(props.node))
const group = computed(() => text.group(props.node))
const tags = computed(() => text.tags(props.node))
const certificates = computed(() => text.certificates(props.node) ?? [])
const caption = computed(() => text.caption(props.node))

const link = computed((): RouteLocationRaw | null => {
  const id = props.node.linkId
  if (id === null) return null
  if (props.node.kind === 'certificate') return { name: 'certificate-detail', params: { id } }
  if (props.node.kind === 'target') return { name: 'target-detail', params: { id } }
  return { name: 'push-job-detail', params: { id } }
})

/**
 * Certificate and device cards (M5 WP-2g G-3): the name opens a small menu with "view in the
 * topology" (narrow the canvas to it, as the list's names do; left out when it is already the
 * one shown) and "details page". Service cards keep their link to the push record.
 */
const route = useRoute()
const router = useRouter()
const menu = computed(() => props.node.kind !== 'service' && link.value !== null)
const shown = computed(() => {
  const id = props.node.linkId
  return props.node.kind === 'target' ? route.query.target === id : route.query.certificate === id
})
const menuOptions = computed<DropdownOption[]>(() => [
  ...(shown.value ? [] : [{ key: 'filter', label: t('topology.node.viewHere') }]),
  { key: 'detail', label: t('topology.node.details') },
])

function choose(key: string | number): void {
  const id = props.node.linkId
  if (id === null) return
  if (key === 'filter') {
    void router.push({
      name: 'topology',
      query: props.node.kind === 'target' ? { target: id } : { certificate: id },
    })
  } else if (link.value) {
    void router.push(link.value)
  }
}
</script>

<template>
  <div
    class="crx-node topology-node"
    :class="[
      `topology-node--${node.level}`,
      { 'crx-node--selected': selected, 'crx-node--wide': node.kind === 'service' },
    ]"
    :data-kind="node.kind"
  >
    <handle
      type="target"
      :position="Position.Left"
      :connectable="false"
      class="topology-handle"
    />
    <div class="head">
      <span class="crx-node__icon">
        <n-icon
          :component="icon"
          :size="18"
        />
      </span>
      <span
        v-if="text.deviceName(node)"
        class="device"
        :title="text.deviceName(node)"
      >{{ text.deviceName(node) }}</span>
      <status-badge
        :status="node.level"
        :label="text.badge(node)"
      />
    </div>
    <div class="crx-node__title name">
      <n-dropdown
        v-if="menu"
        trigger="click"
        placement="bottom-start"
        :options="menuOptions"
        @select="choose"
      >
        <button
          type="button"
          class="crx-link crx-link--button nodrag"
          aria-haspopup="menu"
          :data-testid="`topology-node-menu-${node.kind}`"
        >
          {{ text.title(node) }}
        </button>
      </n-dropdown>
      <router-link
        v-else-if="link"
        class="crx-link nodrag"
        :to="link"
      >
        {{ text.title(node) }}
      </router-link>
      <span v-else>{{ text.title(node) }}</span>
      <n-tag
        v-for="tag in tags"
        :key="tag"
        size="small"
        :bordered="false"
        round
      >
        {{ tag }}
      </n-tag>
    </div>
    <div
      v-for="line in group"
      :key="line"
      class="crx-node__meta extra"
    >
      {{ line }}
    </div>
    <div
      v-for="item in certificates"
      :key="item.key"
      class="crx-node__meta certificate"
    >
      <div>{{ item.name }}</div>
      <div>
        <router-link
          v-if="item.jobId"
          class="crx-link nodrag"
          :to="{ name: 'push-job-detail', params: { id: item.jobId } }"
        >
          {{ item.push }}
        </router-link>
        <template v-else>
          {{ item.push }}
        </template>
        · {{ item.state }}
      </div>
    </div>
    <div
      v-if="caption"
      class="crx-node__meta"
    >
      {{ caption }}
    </div>
    <div
      v-if="usage"
      class="crx-node__meta usage"
      :class="{ 'usage--warn': usage.warn }"
    >
      {{ usage.text }}
    </div>
    <div
      v-if="text.countdown(node)"
      class="countdown"
    >
      {{ text.countdown(node) }}
    </div>
    <handle
      type="source"
      :position="Position.Right"
      :connectable="false"
      class="topology-handle"
    />
  </div>
</template>

<style scoped>
.head {
  display: flex;
  align-items: center;
  justify-content: space-between;
  gap: var(--space-2);
}

.device {
  flex: 1;
  min-width: 0;
  overflow: hidden;
  font-weight: 600;
  text-overflow: ellipsis;
  white-space: nowrap;
}

/* Tags that do not fit behind the name start the next line at its left edge. */
.name {
  display: flex;
  flex-wrap: wrap;
  align-items: center;
  gap: var(--space-1) var(--space-2);
  overflow-wrap: anywhere;
}

.usage,
.extra {
  margin-top: var(--space-1);
  overflow-wrap: anywhere;
}

/* One block per certificate, set off from the next by a hairline (M5 WP-4q). */
.certificate {
  margin-top: var(--space-1);
  overflow-wrap: anywhere;
}

.certificate + .certificate {
  padding-top: var(--space-1);
  border-top: 1px solid var(--hairline);
}

.usage--warn {
  color: var(--status-soon);
}

.countdown {
  margin-top: var(--space-1);
  font-size: var(--type-caption-size);
  line-height: var(--type-caption-line);
  color: var(--accent);
}

.topology-handle {
  opacity: 0;
  pointer-events: none;
}
</style>

<style>
/*
 * Status stripe on the left edge (owner request 2026-12-13): the node's level in its status
 * colour, so a failed or rolled-back device stands out before reading the badge. "Unknown"
 * (never pushed) stays neutral.
 */
.topology-node {
  --topology-stripe: var(--input-border);

  box-shadow: inset 4px 0 0 var(--topology-stripe), var(--shadow-card);
}

.topology-node--valid { --topology-stripe: var(--status-valid); }
.topology-node--soon { --topology-stripe: var(--status-soon); }
.topology-node--urgent { --topology-stripe: var(--status-urgent); }
.topology-node--expired { --topology-stripe: var(--status-expired); }
.topology-node--critical { --topology-stripe: var(--status-critical); }
.topology-node--running { --topology-stripe: var(--status-running); }

/*
 * Dark theme: the canvas sits on a bg-100 card, so a bg-100 node with the DS hairline ring
 * almost disappears. Lift the node one surface step and outline it with the input border.
 */
[data-theme='dark'] .topology-node {
  background: var(--bg-200);
  box-shadow: inset 4px 0 0 var(--topology-stripe), 0 0 0 1px var(--input-border), var(--shadow-card);
}

[data-theme='dark'] .topology-node .crx-node__icon {
  background: var(--bg-300);
}
</style>
