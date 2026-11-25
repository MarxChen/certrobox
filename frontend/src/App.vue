<script setup lang="ts">
import {
  NButton,
  NConfigProvider,
  NDialogProvider,
  NLayout,
  NLayoutContent,
  NLayoutHeader,
  NMessageProvider,
  NSpace,
  NText,
  dateZhTW,
  darkTheme,
  zhTW,
} from 'naive-ui'
import { useI18n } from 'vue-i18n'
import { computed } from 'vue'
import { useRouter } from 'vue-router'

import { usePreferredDark } from './composables/usePreferredDark'
import { useAuthStore } from './stores/auth'

const { t } = useI18n()
const router = useRouter()
const auth = useAuthStore()
const prefersDark = usePreferredDark()
const theme = computed(() => (prefersDark.value ? darkTheme : null))

async function logout(): Promise<void> {
  await auth.logout()
  await router.replace({ name: 'login' })
}
</script>

<template>
  <n-config-provider
    :locale="zhTW"
    :date-locale="dateZhTW"
    :theme="theme"
  >
    <n-message-provider>
      <n-dialog-provider>
        <n-layout class="app-shell">
          <n-layout-header
            bordered
            class="app-header"
          >
            <router-link
              to="/"
              class="brand"
            >
              <n-text strong>
                {{ t('app.name') }}
              </n-text>
            </router-link>
            <n-text depth="3">
              {{ t('app.tagline') }}
            </n-text>
            <n-space
              v-if="auth.me"
              class="user-menu"
              align="center"
            >
              <n-button
                text
                @click="router.push({ name: 'account' })"
              >
                {{ auth.me.display_name || auth.me.username }}
              </n-button>
              <n-button
                size="small"
                @click="logout"
              >
                {{ t('nav.logout') }}
              </n-button>
            </n-space>
          </n-layout-header>
          <n-layout-content content-class="app-content">
            <router-view />
          </n-layout-content>
        </n-layout>
      </n-dialog-provider>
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

.brand {
  text-decoration: none;
}

.user-menu {
  margin-left: auto;
}

.app-content {
  padding: 24px;
}
</style>
