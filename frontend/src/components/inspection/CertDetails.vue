<script setup lang="ts">
/** "查看憑證資訊" (02 section 5.4 item 4): SAN, fingerprint, key, extensions in brief, PEM. */
import { NDescriptions, NDescriptionsItem, NInput, useMessage } from 'naive-ui'
import { computed } from 'vue'
import { useI18n } from 'vue-i18n'

import type { CertInfo } from '@/api/inspections'
import ActionButton from '@/components/ActionButton.vue'
import { colonHex } from '@/composables/certificateList'
import { pemOf } from '@/composables/inspections'
import { useLabels } from '@/composables/useLabels'

const props = defineProps<{ cert: CertInfo }>()

const { t } = useI18n()
const message = useMessage()
const labels = useLabels()

const pem = computed(() => pemOf(props.cert.der_b64))
const san = computed(() =>
  [...props.cert.san_dns, ...props.cert.san_ip].join(t('common.listSeparator')) || t('common.none'),
)

async function copy(): Promise<void> {
  try {
    await navigator.clipboard.writeText(pem.value)
    message.success(t('inspection.cert.copied'))
  } catch {
    message.error(t('inspection.cert.copyFailed'))
  }
}
</script>

<template>
  <div class="cert-details">
    <n-descriptions
      :column="1"
      label-placement="left"
      size="small"
      bordered
    >
      <n-descriptions-item :label="t('inspection.cert.subject')">
        <span class="crx-break">{{ cert.subject }}</span>
      </n-descriptions-item>
      <n-descriptions-item :label="t('inspection.cert.issuer')">
        <span class="crx-break">{{ cert.issuer }}</span>
      </n-descriptions-item>
      <n-descriptions-item :label="t('inspection.cert.san')">
        <span class="crx-break">{{ san }}</span>
      </n-descriptions-item>
      <n-descriptions-item :label="t('inspection.cert.validity')">
        {{
          t('inspection.cert.validityRange', {
            from: labels.dateTime(cert.not_before),
            to: labels.dateTime(cert.not_after),
          })
        }}
      </n-descriptions-item>
      <n-descriptions-item :label="t('inspection.cert.serial')">
        <span class="crx-mono crx-break">{{ colonHex(cert.serial) }}</span>
      </n-descriptions-item>
      <n-descriptions-item :label="t('inspection.cert.sha256')">
        <span class="crx-mono crx-break">{{ colonHex(cert.sha256) }}</span>
      </n-descriptions-item>
      <n-descriptions-item :label="t('inspection.cert.key')">
        {{ cert.key }}
      </n-descriptions-item>
      <n-descriptions-item :label="t('inspection.cert.signature')">
        {{ cert.signature_hash }}
      </n-descriptions-item>
    </n-descriptions>
    <div class="pem">
      <n-input
        :value="pem"
        type="textarea"
        readonly
        :autosize="{ minRows: 4, maxRows: 10 }"
        class="crx-mono"
        :input-props="{ 'aria-label': t('inspection.cert.pem'), spellcheck: false }"
      />
      <action-button
        size="small"
        class="crx-no-print"
        @click="copy"
      >
        {{ t('inspection.cert.copyPem') }}
      </action-button>
    </div>
  </div>
</template>

<style scoped>
.cert-details {
  display: flex;
  flex-direction: column;
  gap: var(--space-2);
}

.pem {
  display: flex;
  flex-direction: column;
  align-items: flex-end;
  gap: var(--space-2);
}

.crx-break {
  overflow-wrap: anywhere;
}
</style>
