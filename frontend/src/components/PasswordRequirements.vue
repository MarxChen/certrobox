<script setup lang="ts">
/**
 * The rules a new password must meet, ticked off while typing (only the rules the browser can
 * check; the server checks again, plus the common-password list and history).
 */
// Renamed: <circle> in a template is the SVG element.
import { Check as CheckIcon, Circle as CircleIcon } from '@vicons/tabler'
import { NIcon, NText } from 'naive-ui'
import { computed } from 'vue'
import { useI18n } from 'vue-i18n'

import type { PasswordRules } from '@/api/passwordPolicies'
import { checkRules } from '@/auth/passwordRules'

const props = defineProps<{
  rules: PasswordRules
  password: string
  username: string
}>()

const { t } = useI18n()

const checks = computed(() => checkRules(props.rules, props.password, props.username))
</script>

<template>
  <div class="requirements">
    <ul :aria-label="t('passwordRules.title')">
      <li
        v-for="check in checks"
        :key="check.code"
        :class="{ ok: check.ok && password.length > 0 }"
      >
        <n-icon
          size="14"
          aria-hidden="true"
        >
          <check-icon v-if="check.ok && password.length > 0" />
          <circle-icon v-else />
        </n-icon>
        <span>{{ t(`passwordRules.requirements.${check.code}`, { n: check.count ?? 0 }) }}</span>
        <span class="sr-only">
          {{ check.ok && password.length > 0 ? t('passwordRules.met') : t('passwordRules.notMet') }}
        </span>
      </li>
    </ul>
    <n-text
      depth="3"
      class="crx-help"
    >
      <template v-if="rules.check_common_passwords">
        {{ t('passwordRules.serverCommon') }}
      </template>
      <template v-if="rules.history_count > 0">
        {{ t('passwordRules.serverHistory', { n: rules.history_count }) }}
      </template>
    </n-text>
  </div>
</template>

<style scoped>
.requirements {
  display: flex;
  flex-direction: column;
  gap: var(--space-1);
  margin-bottom: var(--space-3);
}

ul {
  margin: 0;
  padding: 0;
  list-style: none;
  font-size: 13px;
  color: var(--ink-muted);
}

li {
  display: flex;
  align-items: center;
  gap: 6px;
}

li.ok {
  color: var(--status-valid, var(--ink));
}

.sr-only {
  position: absolute;
  width: 1px;
  height: 1px;
  overflow: hidden;
  clip-path: inset(50%);
  white-space: nowrap;
}
</style>
