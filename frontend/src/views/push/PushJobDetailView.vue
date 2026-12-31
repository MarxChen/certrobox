<script setup lang="ts">
/**
 * One push or cleanup job (M4 WP-4b): its result (M4-Q06 colors), the fingerprints before and
 * after, and the steps as a timeline. While the job is queued or running the page refreshes
 * every 3 seconds and stops when it is done (W4-g). A job refused because the device cannot be
 * rolled back offers to push again with "accept no rollback" (W4-f).
 */
import {
  NAlert,
  NCard,
  NDescriptions,
  NDescriptionsItem,
  NSpin,
  NText,
  NTimeline,
  NTimelineItem,
} from 'naive-ui'
import { computed, onBeforeUnmount, onMounted, ref } from 'vue'
import { useI18n } from 'vue-i18n'
import { RouterLink, useRouter } from 'vue-router'

import { pushApi, type PushBinding, type PushJobDetail } from '@/api/pushJobs'
import ActionButton from '@/components/ActionButton.vue'
import CardHeader from '@/components/CardHeader.vue'
import PushDialog from '@/components/push/PushDialog.vue'
import StatusBadge from '@/components/StatusBadge.vue'
import { colonHex } from '@/composables/certificateList'
import {
  POLL_MS,
  canRetryAcceptingNoRollback,
  deletedObjects,
  deviceCertificate,
  isActive,
  jobLevel,
  seconds,
  serversWithoutIt,
  warnedServers,
  warnings,
} from '@/composables/pushJobs'
import { serverText } from '@/composables/targets'
import { useApiError } from '@/composables/useApiError'
import { useLabels } from '@/composables/useLabels'
import { usePushLabels } from '@/composables/usePushLabels'
import { useAuthStore } from '@/stores/auth'
import { useBreadcrumbLabel } from '@/stores/breadcrumbs'

const props = defineProps<{ id: string }>()

const { t } = useI18n()
const router = useRouter()
const auth = useAuthStore()
const describe = useApiError()
const labels = useLabels()
const pushLabels = usePushLabels()

const job = ref<PushJobDetail | null>(null)
const error = ref<string | null>(null)
let timer: ReturnType<typeof setTimeout> | null = null
let stopped = false

useBreadcrumbLabel(() => (job.value ? labels.dateTime(job.value.created_at) : null))

const resultLabel = computed(() => {
  const current = job.value
  return current ? pushLabels.result(current) : ''
})
const serverNames = (servers: readonly string[]) =>
  servers.map(serverText).join(t('common.listSeparator'))
/** One about virtual servers names them (M5 WP-4m). */
const jobWarnings = computed(() => {
  const current = job.value
  if (!current) return []
  return warnings(current.result).map((code) => {
    const text = pushLabels.warning(code)
    const names = serverNames(warnedServers(current, code))
    return names ? t('push.detail.serverWarning', { names, text }) : text
  })
})
const withoutIt = computed(() =>
  job.value?.outcome === 'partly_confirmed' ? serverNames(serversWithoutIt(job.value)) : null,
)
/** M5 WP-4t (T-14): what the device said it uses, before and after. */
const onDevice = computed(() => {
  const current = job.value
  if (!current || current.job_type === 'cleanup') return []
  return (['previous', 'current'] as const).flatMap((when) => {
    const certificate = deviceCertificate(current.result, when)
    return certificate ? [{ when, certificate }] : []
  })
})
const deleted = computed(() => deletedObjects(job.value?.result ?? null))
/** The SSL Check did not stop it: a forced push (M5 WP-4t), or a shared certificate (WP-4u), which
 * the job tells only by having gone on to change the device. */
const wentOn = computed(
  () => job.value?.force === true || (job.value?.steps ?? []).some((s) => s.step === 'upload'),
)
const canPush = computed(
  () =>
    job.value !== null &&
    auth.can('push.execute', { tenantId: job.value.tenant_id, siteId: job.value.site_id }),
)
const offerAccept = computed(
  () => job.value !== null && canPush.value && canRetryAcceptingNoRollback(job.value),
)
const binding = computed<PushBinding | null>(() =>
  job.value
    ? {
        id: job.value.binding_id,
        certificate_id: job.value.certificate_id,
        certificate_name: job.value.certificate_name ?? '',
        target_name: job.value.target_name,
        service: job.value.service,
        scope: job.value.scope,
        usage: job.value.usage,
        adds_entry: job.value.adds_entry,
      }
    : null,
)
const showPush = ref(false)

function schedule(): void {
  if (timer !== null) clearTimeout(timer)
  timer = null
  if (!stopped && isActive(job.value)) timer = setTimeout(() => void load(true), POLL_MS)
}

/** `polling`: the page refreshing itself, which is not user activity (idle logout). */
async function load(polling = false): Promise<void> {
  try {
    job.value = await pushApi.get(props.id, polling)
    error.value = null
  } catch (e) {
    error.value = describe(e)
  }
  schedule()
}

onMounted(() => load())
onBeforeUnmount(() => {
  stopped = true
  if (timer !== null) clearTimeout(timer)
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
      v-if="!job && !error"
      key="loading"
      size="small"
    />

    <n-alert
      v-if="job?.outcome === 'rollback_failed'"
      key="locked"
      type="error"
      :title="t('push.detail.lockedTitle')"
    >
      {{ t('push.detail.lockedBody') }}
      <router-link
        class="crx-link"
        :to="{ name: 'target-detail', params: { id: job.target_id } }"
      >
        {{ t('push.detail.toTarget') }}
      </router-link>
    </n-alert>

    <n-alert
      v-if="job && withoutIt !== null"
      key="partly"
      type="warning"
      :title="t('push.detail.partlyTitle')"
    >
      {{ t('push.detail.partlyBody', { names: withoutIt }) }}
      <router-link
        class="crx-link"
        :to="{ name: 'target-detail', params: { id: job.target_id } }"
      >
        {{ t('push.detail.toTarget') }}
      </router-link>
    </n-alert>

    <n-alert
      v-if="job && offerAccept"
      key="accept"
      type="warning"
      :title="t('push.detail.rollbackUnavailableTitle')"
    >
      <p class="alert-text">
        {{ t('push.detail.rollbackUnavailableBody') }}
      </p>
      <action-button @click="showPush = true">
        {{ t('push.detail.retryAccepting') }}
      </action-button>
    </n-alert>

    <n-card
      v-if="job"
      key="job"
    >
      <template #header>
        <card-header :title="t('push.detail.title')">
          <status-badge
            :status="jobLevel(job)"
            :label="resultLabel"
          />
          <n-text
            v-if="job.status !== 'done'"
            depth="3"
          >
            {{ t('push.detail.refreshing') }}
          </n-text>
          <action-button
            @click="router.push({ name: 'topology', query: { certificate: job.certificate_id } })"
          >
            {{ t('topology.fromJob') }}
          </action-button>
        </card-header>
      </template>
      <n-descriptions
        :column="1"
        label-placement="left"
      >
        <n-descriptions-item
          v-if="job.code"
          :label="t('push.columns.code')"
        >
          {{ pushLabels.code(job.code) }}
        </n-descriptions-item>
        <n-descriptions-item :label="t('push.columns.target')">
          <router-link
            class="crx-link"
            :to="{ name: 'target-detail', params: { id: job.target_id } }"
          >
            {{ job.target_name }}
          </router-link>
          {{
            t('push.detail.targetSuffix', {
              kind: pushLabels.kind(job.target_kind),
              service: pushLabels.placed(job),
            })
          }}
        </n-descriptions-item>
        <n-descriptions-item :label="t('bindings.certificate')">
          <router-link
            class="crx-link"
            :to="{ name: 'certificate-detail', params: { id: job.certificate_id } }"
          >
            {{ job.certificate_name ?? job.certificate_id }}
          </router-link>
          <template v-if="job.version_no !== null">
            · {{ t('bindings.versionNo', { no: job.version_no }) }}
          </template>
        </n-descriptions-item>
        <n-descriptions-item :label="t('push.columns.type')">
          {{ pushLabels.jobType(job.job_type) }} · {{ pushLabels.trigger(job.trigger) }}
          <template v-if="job.attempt > 1">
            · {{ t('push.detail.attempt', { n: job.attempt }) }}
          </template>
        </n-descriptions-item>
        <n-descriptions-item
          v-if="job.retry_of"
          :label="t('push.detail.retryOf')"
        >
          <router-link
            class="crx-link"
            :to="{ name: 'push-job-detail', params: { id: job.retry_of } }"
          >
            {{ t('push.detail.previousJob') }}
          </router-link>
        </n-descriptions-item>
        <n-descriptions-item
          v-if="job.next_retry_at"
          :label="t('push.detail.nextRetry')"
        >
          {{ labels.dateTime(job.next_retry_at) }}
        </n-descriptions-item>
        <n-descriptions-item :label="t('push.detail.acceptNoRollback')">
          {{ job.accept_no_rollback ? t('common.yes') : t('common.no') }}
        </n-descriptions-item>
        <n-descriptions-item
          v-if="job.job_type === 'push'"
          :label="t('push.dialog.force')"
        >
          {{ job.force ? t('common.yes') : t('common.no') }}
        </n-descriptions-item>
        <n-descriptions-item
          v-for="held in onDevice"
          :key="held.when"
          :label="t(`push.detail.device.${held.when}`)"
        >
          {{ held.certificate.name ?? t('push.detail.device.unused') }}
          <div
            v-for="told in held.certificate.values"
            :key="told.key"
          >
            <n-text depth="3">
              {{ t(`push.detail.device.${told.key}`) }}
            </n-text>
            <span class="mono told">{{ told.key === 'public_key' ? told.value : colonHex(told.value) }}</span>
          </div>
        </n-descriptions-item>
        <n-descriptions-item :label="t('push.detail.pre')">
          <span class="mono">{{ job.pre_fingerprint ? colonHex(job.pre_fingerprint) : t('common.none') }}</span>
        </n-descriptions-item>
        <n-descriptions-item :label="t('push.detail.post')">
          <span class="mono">{{ job.post_fingerprint ? colonHex(job.post_fingerprint) : t('common.none') }}</span>
        </n-descriptions-item>
        <n-descriptions-item
          v-if="jobWarnings.length > 0"
          :label="t('push.detail.warnings')"
        >
          {{ jobWarnings.join(t('common.listSeparator')) }}
        </n-descriptions-item>
        <n-descriptions-item :label="t('push.columns.created')">
          {{ labels.dateTime(job.created_at) }}
        </n-descriptions-item>
        <n-descriptions-item :label="t('push.detail.started')">
          {{ labels.dateTime(job.started_at) }}
        </n-descriptions-item>
        <n-descriptions-item :label="t('push.columns.finished')">
          {{ labels.dateTime(job.finished_at) }}
        </n-descriptions-item>
      </n-descriptions>
    </n-card>

    <n-card
      v-if="job"
      key="steps"
      :title="t('push.detail.steps')"
    >
      <n-text
        v-if="job.steps.length === 0"
        depth="3"
      >
        {{
          job.status === 'done'
            ? t('push.detail.noSteps')
            : job.status === 'running'
              ? t('push.detail.running')
              : t('push.detail.waiting')
        }}
      </n-text>
      <n-timeline v-else>
        <n-timeline-item
          v-for="step in job.steps"
          :key="step.seq"
          :type="step.ok ? 'success' : 'error'"
          :title="pushLabels.step(step.step)"
          :time="`${labels.dateTime(step.started_at)} · ${t('push.detail.seconds', { s: seconds(step.started_at, step.finished_at) ?? 0 })}`"
        >
          <div class="step-body">
            <span>{{ step.ok ? t('push.detail.stepOk') : t('push.detail.stepFailed') }}</span>
            <span v-if="step.code"> · {{ pushLabels.stepCode(step.code, wentOn) }}</span>
            <span
              v-if="step.detail"
              class="mono detail"
            > · {{ pushLabels.stepDetail(step) }}</span>
          </div>
          <div
            v-if="step.step === 'cleanup' && step.ok"
            class="step-body"
          >
            <template v-if="deleted.length > 0">
              {{ t('push.detail.deleted') }}
              <span class="mono detail">{{ deleted.join(t('common.listSeparator')) }}</span>
            </template>
            <template v-else>
              {{ t('push.detail.deletedNone') }}
            </template>
            <n-text depth="3">
              · {{ t('push.detail.keptInUse') }}
            </n-text>
          </div>
        </n-timeline-item>
      </n-timeline>
    </n-card>
  </div>

  <push-dialog
    v-model:show="showPush"
    :binding="binding"
    :accept-no-rollback="true"
  />
</template>

<style scoped>
.stack {
  display: flex;
  flex-direction: column;
  gap: var(--space-4);
}

.mono {
  font-family: var(--font-mono);
  word-break: break-all;
}

.told {
  margin-left: var(--space-2);
}

.alert-text {
  margin: 0 0 var(--space-2);
}

.detail {
  color: var(--ink-muted, inherit);
}
</style>
