<script setup lang="ts">
import { NButton, NCard, NSpace, NTag, NText } from 'naive-ui'
import { storeToRefs } from 'pinia'
import { computed, onMounted } from 'vue'
import { useI18n } from 'vue-i18n'

import { useHealthStore } from '@/stores/health'

const { t } = useI18n()
const health = useHealthStore()
const { state, version } = storeToRefs(health)

const tagType = computed(() => {
  if (state.value === 'ok') return 'success'
  if (state.value === 'error') return 'error'
  return 'default'
})

onMounted(() => {
  void health.check()
})
</script>

<template>
  <n-card :title="t('health.title')">
    <n-space align="center">
      <n-text>{{ t('health.api') }}</n-text>
      <n-tag :type="tagType">
        {{ t(`health.${state}`) }}
      </n-tag>
      <n-text
        v-if="version"
        depth="3"
      >
        {{ t('health.version', { version }) }}
      </n-text>
      <n-button
        size="small"
        :loading="state === 'checking'"
        @click="health.check()"
      >
        {{ t('health.retry') }}
      </n-button>
    </n-space>
  </n-card>
</template>
