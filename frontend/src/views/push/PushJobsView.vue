<script setup lang="ts">
/**
 * Push history (M4 WP-4b): every push and cleanup job the person can read (`cert.read`),
 * filtered by result, state and type.
 */
import { NAlert, NCard, NSelect, NSpace, NText } from 'naive-ui'
import { computed, ref } from 'vue'
import { useI18n } from 'vue-i18n'

import {
  JOB_TYPES,
  OUTCOMES,
  type Outcome,
  type PushJobType,
  type PushStatus,
} from '@/api/pushJobs'
import PageHeader from '@/components/PageHeader.vue'
import PushJobsTable from '@/components/push/PushJobsTable.vue'
import { usePushLabels } from '@/composables/usePushLabels'

const { t } = useI18n()
const pushLabels = usePushLabels()

const outcome = ref<Outcome | null>(null)
const status = ref<PushStatus | null>(null)
const jobType = ref<PushJobType | null>(null)
const error = ref<string | null>(null)

const filter = computed(() => ({
  outcome: outcome.value,
  status: status.value,
  job_type: jobType.value,
}))

const outcomeOptions = computed(() =>
  OUTCOMES.map((o) => ({ label: pushLabels.outcome(o), value: o })),
)
const statusOptions = computed(() =>
  (['queued', 'running', 'done'] as const).map((s) => ({ label: pushLabels.status(s), value: s })),
)
const typeOptions = computed(() =>
  JOB_TYPES.map((s) => ({ label: pushLabels.jobType(s), value: s })),
)
</script>

<template>
  <page-header :title="t('push.title')" />
  <n-card>
    <n-text
      depth="3"
      class="crx-help intro"
    >
      {{ t('push.intro') }}
    </n-text>
    <n-alert
      v-if="error"
      type="error"
      :show-icon="false"
      class="gap"
    >
      {{ error }}
    </n-alert>
    <n-space
      :wrap="true"
      class="gap"
    >
      <n-select
        v-model:value="outcome"
        :options="outcomeOptions"
        :placeholder="t('push.filterOutcome')"
        clearable
        class="filter"
      />
      <n-select
        v-model:value="status"
        :options="statusOptions"
        :placeholder="t('push.filterStatus')"
        clearable
        class="filter"
      />
      <n-select
        v-model:value="jobType"
        :options="typeOptions"
        :placeholder="t('push.filterType')"
        clearable
        class="filter"
      />
    </n-space>
    <push-jobs-table
      :filter="filter"
      @error="(e) => (error = e)"
    />
  </n-card>
</template>

<style scoped>
.intro {
  display: block;
  margin-bottom: var(--space-3);
}

.gap {
  margin-bottom: var(--space-3);
}

.filter {
  width: 200px;
}
</style>
