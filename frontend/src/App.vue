<script setup lang="ts">
import {
  NConfigProvider,
  NLayout,
  NLayoutContent,
  NLayoutHeader,
  NMessageProvider,
  NText,
  dateZhTW,
  darkTheme,
  zhTW,
} from 'naive-ui'
import { useI18n } from 'vue-i18n'
import { computed } from 'vue'
import { usePreferredDark } from './composables/usePreferredDark'

const { t } = useI18n()
const prefersDark = usePreferredDark()
const theme = computed(() => (prefersDark.value ? darkTheme : null))
</script>

<template>
  <n-config-provider
    :locale="zhTW"
    :date-locale="dateZhTW"
    :theme="theme"
  >
    <n-message-provider>
      <n-layout class="app-shell">
        <n-layout-header
          bordered
          class="app-header"
        >
          <n-text strong>
            {{ t('app.name') }}
          </n-text>
          <n-text depth="3">
            {{ t('app.tagline') }}
          </n-text>
        </n-layout-header>
        <n-layout-content content-class="app-content">
          <router-view />
        </n-layout-content>
      </n-layout>
    </n-message-provider>
  </n-config-provider>
</template>

<style>
html,
body,
#app {
  height: 100%;
  margin: 0;
}

.app-shell {
  height: 100%;
}

.app-header {
  display: flex;
  align-items: baseline;
  gap: 12px;
  padding: 12px 24px;
}

.app-content {
  padding: 24px;
}
</style>
