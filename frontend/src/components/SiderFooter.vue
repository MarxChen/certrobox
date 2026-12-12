<script setup lang="ts">
/**
 * Bottom of the side menu (docs/ui/components/AppShell.md, 側欄底部):
 * - push agents: all-in-one mode has one built-in agent. Nothing reports whether it is up yet,
 *   so this states the count with a neutral dot and never claims "connected" (W2-Q2); live
 *   status comes with external agents (M5 mode B).
 * - a shortcut, as a plain link: "back to certificates" on a certificate's detail page (the
 *   list as it was left), otherwise "import certificate" for accounts that may import.
 * - the version reported by /health.
 * Collapsed to icons, only the dot stays (its meaning in the tooltip).
 */
import { ArrowLeft, FileImport } from '@vicons/tabler'
import { NIcon } from 'naive-ui'
import { storeToRefs } from 'pinia'
import { computed, onMounted } from 'vue'
import { useI18n } from 'vue-i18n'
import { RouterLink, useRoute, type RouteLocationRaw } from 'vue-router'

import { useAuthStore } from '@/stores/auth'
import { useBreadcrumbStore } from '@/stores/breadcrumbs'
import { useHealthStore } from '@/stores/health'

const props = defineProps<{ collapsed: boolean }>()

/** All-in-one mode (A): the agent built into the worker (V2-Q7). */
const BUILTIN_AGENTS = 1

const { t } = useI18n()
const route = useRoute()
const auth = useAuthStore()
const crumbs = useBreadcrumbStore()
const health = useHealthStore()
const { version } = storeToRefs(health)

onMounted(() => {
  if (version.value === null && health.state !== 'error') void health.check()
})

const shortcut = computed<{ to: RouteLocationRaw; label: string; back: boolean } | null>(() => {
  if (route.name === 'certificate-detail') {
    return {
      to: crumbs.lastLocation.certificates ?? { name: 'certificates' },
      label: t('nav.backToCertificates'),
      back: true,
    }
  }
  if (auth.canAny('cert.write')) {
    return { to: { name: 'certificate-import' }, label: t('nav.quickImport'), back: false }
  }
  return null
})

const agentLine = computed(() => t('nav.agentLine', { n: BUILTIN_AGENTS }))
const agentHint = computed(() => t('nav.agentHint', { n: BUILTIN_AGENTS }))
</script>

<template>
  <div
    class="crx-nav__foot sider-foot"
    :class="{ 'sider-foot--collapsed': props.collapsed }"
  >
    <div
      class="sider-foot__agents"
      :title="agentHint"
      data-testid="sider-agents"
    >
      <span
        class="sider-foot__dot"
        aria-hidden="true"
      />
      <span
        v-if="!props.collapsed"
        class="sider-foot__agents-text"
      >{{ agentLine }}</span>
    </div>
    <template v-if="!props.collapsed">
      <router-link
        v-if="shortcut"
        :to="shortcut.to"
        class="sider-foot__shortcut"
        data-testid="sider-shortcut"
      >
        <n-icon
          :size="16"
          :component="shortcut.back ? ArrowLeft : FileImport"
          aria-hidden="true"
        />
        {{ shortcut.label }}
      </router-link>
      <span
        v-if="version"
        class="crx-nav__version sider-foot__version"
        :title="t('nav.version')"
        translate="no"
        data-testid="sider-version"
      >v{{ version }}</span>
    </template>
  </div>
</template>

<style scoped>
.sider-foot {
  display: flex;
  flex-direction: column;
  gap: var(--space-2);
  margin: 0 var(--space-3);
  padding-bottom: var(--space-3);
}

.sider-foot--collapsed {
  align-items: center;
  margin: 0 var(--space-2);
}

.sider-foot__agents {
  display: flex;
  align-items: center;
  gap: var(--space-2);
  min-height: 24px;
  padding: 0 var(--space-2);
  color: var(--sidebar-muted);
  font-size: var(--type-caption-size);
  line-height: var(--type-caption-line);
}

/* Neutral: the count is known, the connection is not checked yet (W2-Q2). */
.sider-foot__dot {
  flex: none;
  width: 8px;
  height: 8px;
  border-radius: var(--radius-pill);
  background: var(--sidebar-muted);
}

.sider-foot__shortcut {
  display: flex;
  align-items: center;
  gap: var(--space-2);
  height: 36px;
  padding: 0 var(--space-3);
  border-radius: var(--radius-pill);
  background: var(--sidebar-hover);
  color: var(--sidebar-ink);
  font-size: var(--type-body-size);
  font-weight: 600;
  text-decoration: none;
}

.sider-foot__shortcut:hover {
  box-shadow: inset 0 0 0 1px var(--sidebar-muted);
}

.sider-foot__shortcut:focus-visible {
  outline: 2px solid var(--focus-ring);
  outline-offset: 2px;
}

.sider-foot__version {
  align-self: flex-start;
}
</style>
