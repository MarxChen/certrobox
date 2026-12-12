<script setup lang="ts">
import { Activity, Clock, Refresh, Tag } from '@vicons/tabler'
import { NIcon } from 'naive-ui'
import { storeToRefs } from 'pinia'
import { computed, onMounted } from 'vue'
import { useI18n } from 'vue-i18n'

import ActionButton from '@/components/ActionButton.vue'
import KpiTile from '@/components/KpiTile.vue'
import StatusBadge from '@/components/StatusBadge.vue'
import type { KpiTone, StatusLevel } from '@/components/status'
import { useHealthStore, type HealthState } from '@/stores/health'

const { t, locale } = useI18n()
const health = useHealthStore()
const { state, version, checkedAt } = storeToRefs(health)

const STATUS: Record<HealthState, StatusLevel> = {
  checking: 'running',
  ok: 'valid',
  error: 'critical',
}

const tone = computed<KpiTone | undefined>(() => (state.value === 'error' ? 'critical' : undefined))
const lastChecked = computed(() =>
  checkedAt.value ? checkedAt.value.toLocaleTimeString(locale.value) : t('health.unknown'),
)

onMounted(() => {
  void health.check()
})
</script>

<template>
  <section>
    <div class="home-head">
      <h1 class="crx-page-title">
        {{ t('health.title') }}
      </h1>
      <action-button
        size="small"
        :loading="state === 'checking'"
        @click="health.check()"
      >
        <template #icon>
          <n-icon :component="Refresh" />
        </template>
        {{ t('health.retry') }}
      </action-button>
    </div>
    <div class="kpi-row">
      <kpi-tile
        :label="t('health.apiStatus')"
        :caption="t('health.apiStatusSub')"
        :value="t(`health.${state}`)"
        :tone="tone"
        :icon="Activity"
      >
        <template #meta>
          <status-badge
            :status="STATUS[state]"
            :label="t('health.api')"
          />
        </template>
      </kpi-tile>
      <kpi-tile
        :label="t('health.versionLabel')"
        :caption="t('health.versionSub')"
        :value="version ?? t('health.unknown')"
        :icon="Tag"
      />
      <kpi-tile
        :label="t('health.lastChecked')"
        :caption="t('health.lastCheckedSub')"
        :value="lastChecked"
        :icon="Clock"
      />
    </div>
  </section>
</template>

<style scoped>
.home-head {
  display: flex;
  align-items: center;
  justify-content: space-between;
  gap: var(--space-3);
  margin-bottom: var(--space-4);
}

.home-head .crx-page-title {
  margin: 0;
}

.kpi-row {
  display: grid;
  grid-template-columns: repeat(auto-fit, minmax(200px, 1fr));
  gap: var(--space-4);
}
</style>
