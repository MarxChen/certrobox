<script setup lang="ts">
import { NButton, NResult } from 'naive-ui'
import { useI18n } from 'vue-i18n'

const { t } = useI18n()
</script>

<template>
  <n-result
    status="403"
    :title="t('forbidden.title')"
    :description="t('forbidden.body')"
  >
    <template #footer>
      <router-link :to="{ name: 'home' }">
        <n-button>{{ t('forbidden.home') }}</n-button>
      </router-link>
    </template>
  </n-result>
</template>
