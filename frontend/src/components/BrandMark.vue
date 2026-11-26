<script setup lang="ts">
/**
 * Logo mark + CertRobo**X** wordmark (docs/ui/README.md, 品牌識別). The wordmark is typeset,
 * not an image; the mark keeps 25% clear space and is never stretched or recolored.
 */
import { useI18n } from 'vue-i18n'

import markUrl from '@/assets/brand/certrobox-mark.png'

withDefaults(defineProps<{ size?: 'header' | 'login' }>(), { size: 'header' })

const { t } = useI18n()
</script>

<template>
  <span
    class="brand"
    :class="`brand--${size}`"
  >
    <img
      :src="markUrl"
      alt=""
      class="brand__mark"
    >
    <span class="brand__text">
      <span
        class="brand__wordmark"
        translate="no"
      >CertRobo<span class="brand__x">X</span></span>
      <template v-if="size === 'login'">
        <span
          class="brand__slogan"
          translate="no"
        >{{ t('app.slogan') }}</span>
        <span class="brand__description">{{ t('app.description') }}</span>
      </template>
    </span>
  </span>
</template>

<style scoped>
.brand {
  display: inline-flex;
  align-items: center;
  gap: var(--space-2);
}

.brand__mark {
  display: block;
  width: auto;
  height: 24px;
}

.brand__text {
  display: flex;
  flex-direction: column;
}

.brand__wordmark {
  font-family: var(--font-sans);
  font-size: var(--type-wordmark-size);
  line-height: var(--type-wordmark-line);
  font-weight: var(--type-wordmark-weight);
  letter-spacing: -0.01em;
  color: var(--ink);
  white-space: nowrap;
}

.brand__x {
  color: var(--wordmark-x);
}

.brand--login {
  flex-direction: column;
  gap: var(--space-4);
  text-align: center;
}

.brand--login .brand__mark {
  height: 64px;
}

.brand--login .brand__text {
  align-items: center;
  gap: var(--space-1);
}

.brand--login .brand__wordmark {
  font-size: 40px;
  line-height: 48px;
}

.brand__slogan {
  font-size: var(--type-slogan-size);
  line-height: var(--type-slogan-line);
  letter-spacing: 0.01em;
  color: var(--ink-muted);
}

.brand__description {
  font-size: var(--type-caption-size);
  line-height: var(--type-caption-line);
  color: var(--ink-faint);
}
</style>
