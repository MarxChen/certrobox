<script setup lang="ts">
/**
 * M4-Q07: what a certificate change reaches, as a tree. A certificate belongs to one customer,
 * so the levels are certificate → customer → Site → target · service, each binding marked
 * with whether the device has the current version. No graph library (like ChainGraph). The
 * device reverse view and the renewal graph are M7.
 */
import { computed } from 'vue'
import { useI18n } from 'vue-i18n'
import { RouterLink } from 'vue-router'

import type { Binding } from '@/api/targets'
import StatusBadge from '@/components/StatusBadge.vue'
import { bindingState, impactSites } from '@/composables/pushJobs'
import { usePushLabels } from '@/composables/usePushLabels'

const props = defineProps<{
  certificateName: string
  currentVersionId: string | null
  tenantName: string | null
  siteNames: ReadonlyMap<string, string>
  bindings: readonly Binding[]
}>()

const { t } = useI18n()
const pushLabels = usePushLabels()

const siteName = (id: string) => props.siteNames.get(id) ?? id
const sites = computed(() => impactSites(props.bindings, siteName))
const targetCount = computed(() => new Set(props.bindings.map((b) => b.target_id)).size)
</script>

<template>
  <div
    class="impact"
    role="tree"
    :aria-label="t('impact.title')"
  >
    <div class="node node--root">
      <span class="kind">{{ t('impact.certificate') }}</span>
      <span class="name">{{ certificateName }}</span>
      <span class="meta">{{
        t('impact.summary', { sites: sites.length, targets: targetCount, bindings: bindings.length })
      }}</span>
    </div>
    <ul class="level">
      <li>
        <div class="node">
          <span class="kind">{{ t('impact.tenant') }}</span>
          <span class="name">{{ tenantName ?? t('common.none') }}</span>
        </div>
        <ul class="level">
          <li
            v-for="site in sites"
            :key="site.siteId"
          >
            <div class="node">
              <span class="kind">{{ t('impact.site') }}</span>
              <span class="name">{{ siteName(site.siteId) }}</span>
            </div>
            <ul class="level">
              <li
                v-for="binding in site.bindings"
                :key="binding.id"
              >
                <div class="node node--leaf">
                  <span class="kind">{{ t('impact.target') }}</span>
                  <router-link
                    class="crx-link name"
                    :to="{ name: 'target-detail', params: { id: binding.target_id } }"
                  >
                    {{ binding.target_name }}
                  </router-link>
                  <span class="meta">{{ pushLabels.kind(binding.target_kind) }} · {{ pushLabels.service(binding.service) }}</span>
                  <status-badge
                    :status="bindingState(binding, currentVersionId) === 'current' ? 'valid' : 'unknown'"
                    :label="t(`impact.states.${bindingState(binding, currentVersionId)}`)"
                  />
                </div>
              </li>
            </ul>
          </li>
        </ul>
      </li>
    </ul>
  </div>
</template>

<style scoped>
.impact {
  margin-bottom: var(--space-4);
}

.level {
  list-style: none;
  margin: 0;
  padding-left: var(--space-5);
}

.level > li {
  position: relative;
  padding-top: var(--space-2);
}

/* The connector: a vertical line down the level and a short branch to each node. */
.level > li::before {
  content: '';
  position: absolute;
  top: 0;
  bottom: 0;
  left: calc(-1 * var(--space-3));
  width: 2px;
  background: var(--accent);
}

.level > li:last-child::before {
  bottom: auto;
  height: calc(var(--space-2) + 1.1em);
}

.level > li::after {
  content: '';
  position: absolute;
  top: calc(var(--space-2) + 1.1em);
  left: calc(-1 * var(--space-3));
  width: var(--space-3);
  height: 2px;
  background: var(--accent);
}

.node {
  display: inline-flex;
  align-items: center;
  flex-wrap: wrap;
  gap: var(--space-2);
  padding: var(--space-1) var(--space-3);
  border: 1px solid var(--input-border);
  border-radius: var(--radius-md);
  background: var(--bg-100);
}

.node--root {
  border-left: 6px solid var(--accent);
}

.kind {
  font-size: var(--type-caption-size, 12px);
  color: var(--ink-muted, inherit);
}

.name {
  font-weight: 600;
}

.meta {
  color: var(--ink-muted, inherit);
}
</style>
