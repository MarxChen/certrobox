<script setup lang="ts">
/** A switch of the binding form: the switch, what it turns on after it, and what that means below
 * (the owner's order of 2026-12-31, M5 WP-4s). */
import { NFormItem, NSwitch, NText } from 'naive-ui'

defineProps<{ label: string; hint?: string }>()
const value = defineModel<boolean>('value', { required: true })
</script>

<template>
  <n-form-item :show-label="false">
    <div class="switch-field">
      <div class="switch-line">
        <n-switch
          v-model:value="value"
          :aria-label="label"
        />
        <span>{{ label }}</span>
      </div>
      <n-text
        v-if="hint"
        depth="3"
      >
        {{ hint }}
      </n-text>
      <slot />
    </div>
  </n-form-item>
</template>

<style scoped>
.switch-field {
  display: flex;
  flex-direction: column;
  gap: var(--space-1);
}

.switch-line {
  display: flex;
  align-items: center;
  gap: var(--space-2);
}
</style>
