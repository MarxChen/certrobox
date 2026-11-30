<script setup lang="ts">
import { NButton, NResult } from 'naive-ui'
import { useI18n } from 'vue-i18n'
import { useRouter } from 'vue-router'

const { t } = useI18n()
const router = useRouter()
</script>

<template>
  <n-result
    status="403"
    :title="t('forbidden.title')"
    :description="t('forbidden.body')"
  >
    <template #footer>
      <n-button
        type="primary"
        @click="router.push({ name: 'home' })"
      >
        {{ t('forbidden.home') }}
      </n-button>
    </template>
  </n-result>
</template>
