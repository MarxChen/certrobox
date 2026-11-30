<script setup lang="ts">
/** A read-only value to hand to another system (redirect URI, entity ID...) with a copy button. */
import { NInput, NInputGroup, useMessage } from 'naive-ui'
import { useI18n } from 'vue-i18n'

import ActionButton from './ActionButton.vue'

const props = defineProps<{ value: string; label: string }>()

const { t } = useI18n()
const message = useMessage()

async function copy(): Promise<void> {
  try {
    await navigator.clipboard.writeText(props.value)
    message.success(t('users.generatedCopied'))
  } catch {
    message.error(t('users.copyFailed'))
  }
}
</script>

<template>
  <n-input-group class="copy-field">
    <n-input
      :value="value"
      readonly
      class="crx-mono"
      :input-props="{ 'aria-label': label, spellcheck: false }"
    />
    <action-button
      :aria-label="t('users.copy') + ' ' + label"
      data-testid="copy-button"
      @click="copy"
    >
      {{ t('users.copy') }}
    </action-button>
  </n-input-group>
</template>

<style scoped>
.copy-field {
  max-width: 720px;
}
</style>
