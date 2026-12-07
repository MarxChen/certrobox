<script setup lang="ts">
/**
 * The certificate chain graph (02 section 5.4 item 4, M3-Q25): the website certificate at
 * the top, then each level down to the root, joined by a line. Each level shows its type
 * (website certificate, intermediate SubCA, cross certificate, root), where it came from, its
 * judgement and revocation, and "查看憑證資訊" opens the details. No graph library: the chain
 * is a column, and differing platform paths are listed beside it (PlatformPaths).
 *
 * Shared with the certificate page (WP-6b), where a stored chain has no judgement:
 * `judged` false hides the judgement and revocation.
 */
import { ref } from 'vue'
import { useI18n } from 'vue-i18n'

import type { CheckFinding } from '@/api/inspections'
import ActionButton from '@/components/ActionButton.vue'
import StatusBadge from '@/components/StatusBadge.vue'
import { SEVERITY_BADGE, commonName, type ChainLayer } from '@/composables/inspections'
import { useLabels } from '@/composables/useLabels'

import CertDetails from './CertDetails.vue'

withDefaults(
  defineProps<{
    layers: readonly ChainLayer[]
    /** i18n group for the source labels: a file has no server, a stored chain neither. */
    sources?: 'sources' | 'fileSources' | 'storedSources'
    judged?: boolean
    /** Text of a finding (the page owns the translation and its parameters). */
    describe?: (finding: CheckFinding) => string
  }>(),
  { sources: 'sources', judged: true, describe: (f: CheckFinding) => f.code },
)

const { t } = useI18n()
const labels = useLabels()
const open = ref(new Set<string>())

function toggle(sha256: string): void {
  const next = new Set(open.value)
  if (next.has(sha256)) next.delete(sha256)
  else next.add(sha256)
  open.value = next
}

function revocationLabel(layer: ChainLayer): string {
  const r = layer.revocation
  if (!r) return ''
  const via = r.method ? t('inspection.revocation.via', { method: r.method.toUpperCase() }) : ''
  return `${t(`inspection.revocation.${r.status}`)}${via}`
}

function revocationLevel(layer: ChainLayer) {
  const status = layer.revocation?.status
  return status === 'good' ? 'valid' : status === 'revoked' ? 'critical' : 'soon'
}

function name(layer: ChainLayer): string {
  return layer.cert ? commonName(layer.cert.subject) : `${layer.sha256.slice(0, 16)}…`
}
</script>

<template>
  <ol class="chain">
    <li
      v-for="layer in layers"
      :key="layer.sha256"
      class="layer crx-print-block"
      :class="[
        `layer--${layer.kind}`,
        layer.worst ? `layer--${layer.worst}` : judged ? 'layer--ok' : '',
      ]"
      :data-kind="layer.kind"
    >
      <div class="head">
        <span class="level">{{ t('inspection.layer', { n: layer.level }) }}</span>
        <span class="kind">{{ t(`inspection.layers.${layer.kind}`) }}</span>
        <span class="source">{{ t(`inspection.${sources}.${layer.source}`) }}</span>
      </div>
      <div class="name">
        {{ name(layer) }}
      </div>
      <div
        v-if="layer.cert"
        class="crx-muted meta"
      >
        {{
          t('inspection.layerMeta', {
            issuer: commonName(layer.cert.issuer),
            date: labels.date(layer.cert.not_after),
          })
        }}
      </div>
      <div
        v-if="judged"
        class="badges"
      >
        <status-badge
          v-if="layer.worst"
          :status="SEVERITY_BADGE[layer.worst]"
          :label="t(`inspection.severities.${layer.worst}`)"
          :value="layer.findings.length"
        />
        <status-badge
          v-else
          status="valid"
          :label="t('inspection.verdicts.ok')"
        />
        <status-badge
          v-if="layer.revocation"
          :status="revocationLevel(layer)"
          :label="revocationLabel(layer)"
        />
        <span
          v-else-if="layer.kind === 'root'"
          class="crx-muted"
        >{{ t('inspection.revocation.notChecked') }}</span>
      </div>
      <ul
        v-if="judged && layer.findings.length"
        class="findings"
      >
        <li
          v-for="(finding, i) in layer.findings"
          :key="`${finding.code}-${i}`"
        >
          {{ describe(finding) }}
        </li>
      </ul>
      <div
        v-if="layer.cert"
        class="more"
      >
        <action-button
          size="tiny"
          class="crx-no-print"
          :aria-expanded="open.has(layer.sha256)"
          @click="toggle(layer.sha256)"
        >
          {{ open.has(layer.sha256) ? t('inspection.hideDetails') : t('inspection.showDetails') }}
        </action-button>
        <template v-if="open.has(layer.sha256)">
          <!-- A stored chain has no DER here: the certificate page gives its own details. -->
          <slot
            v-if="$slots.details"
            name="details"
            :layer="layer"
          />
          <cert-details
            v-else
            :cert="layer.cert"
          />
        </template>
      </div>
    </li>
  </ol>
</template>

<style scoped>
.chain {
  list-style: none;
  margin: 0;
  padding: 0;
  display: flex;
  flex-direction: column;
  gap: var(--space-4);
}

/*
 * Owner request 2026-12-07 23:41: a thick green bar for a level without findings (bright green
 * on the dark theme), and a frame that stands out on the dark theme. The DS has no
 * fluorescent green, so the dark value is local to this component.
 */
.layer {
  --chain-ok: var(--status-valid);

  position: relative;
  padding: var(--space-3) var(--space-4) var(--space-3) var(--space-5);
  border: 1px solid var(--hairline);
  border-left: 6px solid var(--accent);
  border-radius: var(--radius-md);
  background: var(--bg-100);
}

[data-theme='dark'] .layer {
  --chain-ok: #39ff88;

  border-color: var(--input-border);
  border-left-color: var(--accent);
}

.layer--ok,
[data-theme='dark'] .layer--ok {
  border-left-color: var(--chain-ok);
}

/* The line joining a level to the one above it. */
.layer + .layer::before {
  content: '';
  position: absolute;
  top: calc(-1 * var(--space-4) - 1px);
  left: var(--space-5);
  width: 2px;
  height: var(--space-4);
  background: var(--accent);
}

.layer--warning,
[data-theme='dark'] .layer--warning {
  border-left-color: var(--status-soon);
}

.layer--error,
[data-theme='dark'] .layer--error {
  border-left-color: var(--status-critical);
}

.head {
  display: flex;
  align-items: center;
  flex-wrap: wrap;
  gap: var(--space-2);
}

.level {
  font-size: var(--type-subtitle-size);
  line-height: var(--type-subtitle-line);
  font-weight: var(--type-subtitle-weight);
  color: var(--ink);
}

/* The level type: solid text on a tinted chip, readable on both themes. */
.kind {
  padding: 1px var(--space-2);
  border: 1px solid var(--input-border);
  border-radius: var(--radius-sm);
  background: var(--bg-300);
  color: var(--ink);
  font-size: var(--type-caption-size);
  line-height: var(--type-caption-line);
  font-weight: 600;
}

.source {
  font-size: var(--type-caption-size);
  color: var(--ink-muted);
}

.name {
  margin-top: var(--space-1);
  font-size: var(--type-subtitle-size);
  line-height: var(--type-subtitle-line);
  font-weight: var(--type-subtitle-weight);
  overflow-wrap: anywhere;
}

.meta {
  font-size: var(--type-caption-size);
  overflow-wrap: anywhere;
}

.badges {
  display: flex;
  flex-wrap: wrap;
  align-items: center;
  gap: var(--space-2);
  margin-top: var(--space-2);
}

.findings {
  margin: var(--space-2) 0 0;
  padding-left: var(--space-5);
}

.more {
  margin-top: var(--space-2);
  display: flex;
  flex-direction: column;
  align-items: flex-start;
  gap: var(--space-2);
}
</style>
