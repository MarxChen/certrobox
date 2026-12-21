<script setup lang="ts">
/**
 * One card on the topology canvas (DS TopologyCanvas.md, `.crx-node`): icon, status badge, name
 * (a link to the object's page when there is one) and a one-line caption; a certificate adds its
 * expiry countdown. Handles on both sides carry the lines and are not drawn.
 */
import { Certificate, Plug, Server } from '@vicons/tabler'
import { Handle, Position } from '@xyflow/vue'
import { NIcon } from 'naive-ui'
import { computed } from 'vue'
import type { RouteLocationRaw } from 'vue-router'

import StatusBadge from '@/components/StatusBadge.vue'
import { useTopologyText } from '@/components/topology/useTopologyText'
import type { TopologyNode } from '@/composables/topology'

const props = defineProps<{
  node: TopologyNode
  selected: boolean
}>()

const text = useTopologyText()

const icon = computed(
  () => ({ certificate: Certificate, service: Plug, target: Server })[props.node.kind],
)

const usage = computed(() => text.usage(props.node))

const link = computed((): RouteLocationRaw | null => {
  const id = props.node.linkId
  if (id === null) return null
  if (props.node.kind === 'certificate') return { name: 'certificate-detail', params: { id } }
  if (props.node.kind === 'target') return { name: 'target-detail', params: { id } }
  return { name: 'push-job-detail', params: { id } }
})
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
      <router-link
        v-if="link"
        class="crx-link nodrag"
        :to="link"
      >
        {{ text.title(node) }}
      </router-link>
      <span v-else>{{ text.title(node) }}</span>
    </div>
    <div class="crx-node__meta">
      {{ text.caption(node) }}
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

.name {
  overflow-wrap: anywhere;
}

.usage {
  margin-top: var(--space-1);
  overflow-wrap: anywhere;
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
