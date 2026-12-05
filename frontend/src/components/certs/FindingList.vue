<script setup lang="ts">
/**
 * Import check results (M2-Q09): rejections, warnings and information, each with a severity
 * badge, a translated text and the certificate it concerns.
 */
import { NTooltip } from 'naive-ui'
import { computed } from 'vue'
import { useI18n } from 'vue-i18n'

import type { Finding } from '@/api/certificates'
import StatusBadge from '@/components/StatusBadge.vue'
import { colonHex, shortHex } from '@/composables/certificateList'
import {
  SEVERITY_BADGE,
  findingKey,
  findingParams,
  sortFindings,
} from '@/composables/certificateCreate'
import { useLabels } from '@/composables/useLabels'

const props = defineProps<{ findings: readonly Finding[] }>()

const i18n = useI18n()
const labels = useLabels()

const rows = computed(() =>
  sortFindings(props.findings).map((finding, index) => {
    const key = `certs.findings.${findingKey(finding)}`
    const params = findingParams(finding, (iso) => labels.date(iso))
    const text = i18n.te(key)
      ? i18n.t(key, params)
      : i18n.t('certs.findings.unknown', { code: finding.code })
    // Parsing problems name the file they were found in (counted from 1).
    return {
      id: `${index}-${finding.code}`,
      finding,
      text:
        params.file === undefined
          ? text
          : i18n.t('certs.findings.withFile', { text, n: params.file }),
    }
  }),
)
</script>

<template>
  <ul class="findings">
    <li
      v-for="row in rows"
      :key="row.id"
    >
      <status-badge
        :status="SEVERITY_BADGE[row.finding.severity]"
        :label="i18n.t(`certs.severity.${row.finding.severity}`)"
      />
      <span class="text">{{ row.text }}</span>
      <n-tooltip v-if="row.finding.fingerprint">
        <template #trigger>
          <span class="crx-mono fp">{{ shortHex(row.finding.fingerprint) }}</span>
        </template>
        {{ colonHex(row.finding.fingerprint) }}
      </n-tooltip>
    </li>
  </ul>
</template>

<style scoped>
/* One grid for all rows, so badges, texts and fingerprints line up in columns. */
.findings {
  display: grid;
  grid-template-columns: max-content minmax(0, 1fr) max-content;
  align-items: baseline;
  gap: var(--space-2) var(--space-3);
  margin: 0;
  padding: 0;
  list-style: none;
}

.findings li {
  display: contents;
}

/* Each row starts in the first column, also after a row without a fingerprint. */
.findings li > :first-child {
  grid-column: 1;
  justify-self: start;
}

.text {
  grid-column: 2;
}

.fp {
  grid-column: 3;
  color: var(--ink-muted);
}
</style>
