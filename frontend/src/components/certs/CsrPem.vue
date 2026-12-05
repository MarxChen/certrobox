<script setup lang="ts">
/** A new CSR in PEM, to copy or download and hand to the CA (public data). */
import { NInput, NSpace, NText, useMessage } from 'naive-ui'
import { ref } from 'vue'
import { useI18n } from 'vue-i18n'

import { certificatesApi } from '@/api/certificates'
import ActionButton from '@/components/ActionButton.vue'
import { useCertError } from '@/composables/certificateCreate'

const props = defineProps<{ pem: string; certificateId: string; csrId: string }>()

const { t } = useI18n()
const message = useMessage()
const describe = useCertError()
const downloading = ref(false)

async function copy(): Promise<void> {
  try {
    await navigator.clipboard.writeText(props.pem)
    message.success(t('users.generatedCopied'))
  } catch {
    message.error(t('users.copyFailed'))
  }
}

async function save(): Promise<void> {
  downloading.value = true
  try {
    await certificatesApi.downloadCsr(props.certificateId, props.csrId)
  } catch (e) {
    message.error(describe(e))
  } finally {
    downloading.value = false
  }
}
</script>

<template>
  <div class="csr-pem">
    <n-text
      depth="3"
      class="crx-help"
    >
      {{ t('certs.csr.pemHint') }}
    </n-text>
    <n-input
      :value="pem"
      type="textarea"
      readonly
      :autosize="{ minRows: 6, maxRows: 14 }"
      class="crx-mono"
      :input-props="{ 'aria-label': t('certs.csr.pem'), spellcheck: false }"
    />
    <n-space>
      <action-button @click="copy">
        {{ t('users.copy') }}
      </action-button>
      <action-button
        :loading="downloading"
        @click="save"
      >
        {{ t('certs.csr.download') }}
      </action-button>
    </n-space>
  </div>
</template>

<style scoped>
.csr-pem {
  display: flex;
  flex-direction: column;
  gap: var(--space-2);
}
</style>
