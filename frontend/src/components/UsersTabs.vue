<script setup lang="ts">
/**
 * Tabs of the users page: local accounts (the user list) and external account sources. Each
 * tab is its own route (/admin/users, /admin/users/sources), so links, the breadcrumb and the
 * browser's back button work per tab. Hidden for roles without idp.manage (one tab only).
 */
import { NTab, NTabs } from 'naive-ui'
import { computed } from 'vue'
import { useI18n } from 'vue-i18n'
import { useRouter } from 'vue-router'

import { useAuthStore } from '@/stores/auth'

const props = defineProps<{ current: 'users' | 'user-sources' }>()

const { t } = useI18n()
const router = useRouter()
const auth = useAuthStore()

const visible = computed(() => auth.canAny('idp.manage'))

function go(name: string | number): void {
  if (name !== props.current) void router.push({ name: String(name) })
}
</script>

<template>
  <n-tabs
    v-if="visible"
    type="line"
    :value="current"
    class="users-tabs"
    data-testid="users-tabs"
    @update:value="go"
  >
    <n-tab
      name="users"
      :tab="t('users.tabLocal')"
    />
    <n-tab
      name="user-sources"
      :tab="t('idp.title')"
    />
  </n-tabs>
</template>

<style scoped>
.users-tabs {
  margin-bottom: var(--space-4);
}
</style>
