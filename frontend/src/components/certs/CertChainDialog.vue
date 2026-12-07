<script setup lang="ts">
/**
 * The stored chain of a version in the shared chain graph (M3 WP-6b; its checks are the
 * version's inspection), and its
 * completion (M2 WP-7c on the WP-5 API): intermediates of the same tenant first, then AIA
 * through the worker (up to about 35 seconds). Only the version's chain changes; the root is
 * never stored.
 */
import {
  NAlert,
  NDescriptions,
  NDescriptionsItem,
  NDivider,
  NModal,
  NSpin,
  NTag,
  NText,
  NTooltip,
} from 'naive-ui'
import { computed, ref, watch } from 'vue'
import { useI18n } from 'vue-i18n'

import {
  certificatesApi,
  type CertVersion,
  type ChainCert,
  type ChainCompletionResult,
  type ChainEntry,
} from '@/api/certificates'
import ActionButton from '@/components/ActionButton.vue'
import ChainGraph from '@/components/inspection/ChainGraph.vue'
import { useCertError } from '@/composables/certificateCreate'
import {
  AIA_RESULTS,
  completionFailure,
  completionSummary,
  type CompletionFailure,
} from '@/composables/certificateDownload'
import { colonHex, shortHex } from '@/composables/certificateList'
import { storedLayers } from '@/composables/inspections'
import { useLabels } from '@/composables/useLabels'

import FindingList from './FindingList.vue'

const show = defineModel<boolean>('show', { required: true })
const props = defineProps<{
  certificateId: string
  version: CertVersion
  /** cert.write within the certificate's scope (the API checks again). */
  canComplete: boolean
}>()
const emit = defineEmits<{ changed: [] }>()

const i18n = useI18n()
const { t } = i18n
const describe = useCertError()
const labels = useLabels()

const chain = ref<ChainEntry[]>([])
const loading = ref(false)
const loadError = ref<string | null>(null)
const completing = ref(false)
const result = ref<ChainCompletionResult | null>(null)
const failure = ref<CompletionFailure | null>(null)
const failureText = ref('')

// The shared chain graph (M3 WP-6b), without judgement: that is the version's inspection.
const layers = computed(() => storedLayers(chain.value))
const byFingerprint = computed(() => new Map(chain.value.map((c) => [c.fingerprint_sha256, c])))

// Self-signed by name, as in the list (WP-7a).
const selfSigned = computed(() => props.version.subject_dn === props.version.issuer_dn)
const summary = computed(() =>
  result.value ? completionSummary(result.value, selfSigned.value) : null,
)

async function loadChain(): Promise<void> {
  loading.value = true
  loadError.value = null
  try {
    chain.value = await certificatesApi.chain(props.certificateId, props.version.id)
  } catch (e) {
    loadError.value = describe(e)
  } finally {
    loading.value = false
  }
}

// Immediate: the dialog is mounted already open the first time.
watch(
  show,
  (open) => {
    if (!open) return
    chain.value = []
    result.value = null
    failure.value = null
    void loadChain()
  },
  { immediate: true },
)

async function complete(): Promise<void> {
  if (completing.value) return
  completing.value = true
  result.value = null
  failure.value = null
  try {
    result.value = await certificatesApi.completeChain(props.certificateId, props.version.id)
    if (result.value.changed) {
      await loadChain()
      emit('changed')
    }
  } catch (e) {
    failure.value = completionFailure(e)
    failureText.value = describe(e)
    if (failure.value.kind === 'changed') await loadChain()
  } finally {
    completing.value = false
  }
}

function aiaText(code: string): string {
  return (AIA_RESULTS as readonly string[]).includes(code)
    ? t(`certs.chainCompletion.aia.${code}`)
    : t('certs.chainCompletion.aia.unknown', { code })
}

function sourceText(cert: ChainCert): string {
  const key = `certs.chainCompletion.sources.${cert.source}`
  return i18n.te(key) ? t(key) : cert.source
}
</script>

<template>
  <n-modal
    v-model:show="show"
    preset="card"
    :title="t('certs.chainTitle', { no: version.version_no })"
    :style="{ width: 'min(760px, calc(100vw - 32px))' }"
    :mask-closable="!completing"
  >
    <n-text
      depth="3"
      class="crx-help"
    >
      {{ t('certs.chainHint') }}
    </n-text>
    <n-alert
      v-if="loadError"
      type="error"
      :show-icon="false"
      class="gap"
    >
      {{ loadError }}
    </n-alert>
    <n-spin
      v-if="loading"
      size="small"
    />
    <chain-graph
      v-if="chain.length"
      class="gap"
      :layers="layers"
      sources="storedSources"
      :judged="false"
    >
      <template #details="{ layer }">
        <n-descriptions
          v-if="byFingerprint.get(layer.sha256)"
          :column="1"
          label-placement="left"
          size="small"
          bordered
          class="details"
          :title="byFingerprint.get(layer.sha256)?.self_signed ? t('certs.selfSigned') : undefined"
        >
          <n-descriptions-item :label="t('certs.subject')">
            <span class="crx-mono wrap">{{ byFingerprint.get(layer.sha256)?.subject_dn }}</span>
          </n-descriptions-item>
          <n-descriptions-item :label="t('certs.columns.issuer')">
            <span class="crx-mono wrap">{{ byFingerprint.get(layer.sha256)?.issuer_dn }}</span>
          </n-descriptions-item>
          <n-descriptions-item :label="t('certs.validity')">
            {{ labels.dateTime(byFingerprint.get(layer.sha256)?.not_before ?? '') }} –
            {{ labels.dateTime(byFingerprint.get(layer.sha256)?.not_after ?? '') }}
          </n-descriptions-item>
          <n-descriptions-item :label="t('certs.serial')">
            <span class="crx-mono wrap">{{ colonHex(byFingerprint.get(layer.sha256)?.serial_number ?? '') }}</span>
          </n-descriptions-item>
          <n-descriptions-item :label="t('certs.columns.fingerprint')">
            <span class="crx-mono wrap">{{ colonHex(layer.sha256) }}</span>
          </n-descriptions-item>
        </n-descriptions>
      </template>
    </chain-graph>

    <template v-if="canComplete">
      <n-divider title-placement="left">
        {{ t('certs.chainCompletion.title') }}
      </n-divider>
      <div class="complete">
        <n-text
          depth="3"
          class="crx-help"
        >
          {{ t('certs.chainCompletion.intro') }}
        </n-text>
        <action-button
          :loading="completing"
          :disabled="loading"
          @click="complete"
        >
          {{ t('certs.chainCompletion.run') }}
        </action-button>
      </div>
      <n-text
        v-if="completing"
        depth="3"
        class="crx-help block"
      >
        {{ t('certs.chainCompletion.waiting') }}
      </n-text>

      <template v-if="failure">
        <n-alert
          v-if="failure.kind === 'retry'"
          type="warning"
          :show-icon="false"
          class="gap"
        >
          {{ t('certs.chainCompletion.retry', { error: failureText }) }}
        </n-alert>
        <n-alert
          v-else-if="failure.kind === 'changed'"
          type="warning"
          :show-icon="false"
          class="gap"
        >
          {{ t('certs.chainCompletion.changed') }}
        </n-alert>
        <n-alert
          v-else-if="failure.kind === 'rejected'"
          type="error"
          :show-icon="false"
          :title="t('certs.chainCompletion.rejected')"
          class="gap"
        >
          <finding-list :findings="failure.findings" />
        </n-alert>
        <n-alert
          v-else
          type="error"
          :show-icon="false"
          class="gap"
        >
          {{ failureText }}
        </n-alert>
      </template>

      <template v-if="result && summary">
        <n-alert
          :type="summary.type"
          :show-icon="false"
          class="gap"
        >
          {{ t(`certs.chainCompletion.summary.${summary.key}`) }}
        </n-alert>
        <div class="columns">
          <section
            v-for="side in (['before', 'after'] as const)"
            :key="side"
          >
            <div class="side-title">
              {{ t(`certs.chainCompletion.${side}`) }}
            </div>
            <ol
              v-if="result[side].length"
              class="certs"
            >
              <li
                v-for="c in result[side]"
                :key="c.fingerprint_sha256"
              >
                <span class="crx-mono wrap">{{ c.subject_dn }}</span>
                <span class="meta">
                  <n-tag
                    size="small"
                    :bordered="false"
                  >{{ sourceText(c) }}</n-tag>
                  <n-tooltip>
                    <template #trigger>
                      <span class="crx-mono">{{ shortHex(c.fingerprint_sha256) }}</span>
                    </template>
                    {{ colonHex(c.fingerprint_sha256) }}
                  </n-tooltip>
                  <n-text depth="3">{{ t('certs.chainCompletion.until', { date: labels.date(c.not_after) }) }}</n-text>
                </span>
              </li>
            </ol>
            <n-text
              v-else
              depth="3"
            >
              {{ t('certs.chainCompletion.none') }}
            </n-text>
          </section>
        </div>
        <div
          v-if="result.root"
          class="root"
        >
          <span class="side-title">{{ t('certs.chainCompletion.root') }}</span>
          <span class="crx-mono wrap">{{ result.root.subject_dn }}</span>
          <n-tag
            size="small"
            :bordered="false"
          >
            {{ sourceText(result.root) }}
          </n-tag>
          <n-text depth="3">
            {{ t('certs.chainCompletion.rootNotStored') }}
          </n-text>
        </div>

        <template v-if="result.aia.length">
          <div class="side-title section">
            {{ t('certs.chainCompletion.aiaTitle') }}
          </div>
          <ul class="aia">
            <li
              v-for="(attempt, index) in result.aia"
              :key="`${index}-${attempt.url}`"
            >
              <n-tooltip>
                <template #trigger>
                  <span class="crx-mono">{{ attempt.host ?? attempt.url }}</span>
                </template>
                {{ attempt.url }}
              </n-tooltip>
              <n-text :type="attempt.code === 'ok' ? 'success' : 'warning'">
                {{ aiaText(attempt.code) }}
              </n-text>
            </li>
          </ul>
        </template>

        <template v-if="result.findings.length">
          <div class="side-title section">
            {{ t('certs.chainCompletion.findings') }}
          </div>
          <finding-list :findings="result.findings" />
        </template>
        <template v-if="result.excluded.length">
          <div class="side-title section">
            {{ t('certs.chainCompletion.excluded') }}
          </div>
          <finding-list :findings="result.excluded" />
        </template>
      </template>
    </template>
  </n-modal>
</template>

<style scoped>
.wrap {
  word-break: break-all;
}

.block {
  display: block;
  margin-top: var(--space-2);
}

.gap {
  margin: var(--space-3) 0;
}

.details {
  margin-top: var(--space-2);
}

.complete {
  display: flex;
  align-items: center;
  justify-content: space-between;
  gap: var(--space-3);
}

.columns {
  display: grid;
  grid-template-columns: repeat(auto-fit, minmax(260px, 1fr));
  gap: var(--space-4);
}

.side-title {
  font-weight: 600;
  margin-bottom: var(--space-2);
}

.section {
  margin-top: var(--space-4);
}

.certs,
.aia {
  margin: 0;
  padding-left: 20px;
}

.certs li + li,
.aia li + li {
  margin-top: var(--space-2);
}

.meta {
  display: flex;
  flex-wrap: wrap;
  align-items: center;
  gap: var(--space-2);
  margin-top: 2px;
}

.root {
  display: flex;
  flex-wrap: wrap;
  align-items: center;
  gap: var(--space-2);
  margin-top: var(--space-3);
}

.root .side-title {
  margin-bottom: 0;
}

.aia li {
  display: flex;
  flex-wrap: wrap;
  gap: var(--space-2);
}
</style>
