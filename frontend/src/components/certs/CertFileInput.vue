<script setup lang="ts">
/**
 * Files for a certificate import, chosen or dropped (PEM, DER, PKCS#7, PKCS#12, private
 * keys), plus the password of a PFX or an encrypted key. The files stay in the browser until
 * the form is sent; the password is used for that request only and the parent clears it.
 */
import { NFormItem, NInput, NTag, NText } from 'naive-ui'
import { ref } from 'vue'
import { useI18n } from 'vue-i18n'

import { IMPORT_ACCEPT, mergeFiles } from '@/composables/certificateCreate'

const files = defineModel<File[]>('files', { required: true })
const password = defineModel<string>('password', { required: true })
defineProps<{ disabled?: boolean }>()

const { t } = useI18n()
const dragging = ref(false)

function add(list: FileList | null | undefined): void {
  if (list && list.length > 0) files.value = mergeFiles(files.value, [...list])
}

function onPick(event: Event): void {
  const input = event.target as HTMLInputElement
  add(input.files)
  // Choosing the same file again after removing it must fire `change` again.
  input.value = ''
}

function onDrop(event: DragEvent): void {
  dragging.value = false
  add(event.dataTransfer?.files)
}

function remove(index: number): void {
  files.value = files.value.filter((_, i) => i !== index)
}

function size(bytes: number): string {
  return bytes < 1024
    ? t('certs.upload.bytes', { n: bytes })
    : t('certs.upload.kilobytes', { n: (bytes / 1024).toFixed(1) })
}
</script>

<template>
  <n-form-item
    :label="t('certs.upload.files')"
    :feedback="t('certs.upload.filesHint')"
  >
    <div class="files">
      <label
        class="drop"
        :class="{ 'drop--active': dragging, 'drop--disabled': disabled }"
        @dragover.prevent="dragging = !disabled"
        @dragleave="dragging = false"
        @drop.prevent="disabled ? undefined : onDrop($event)"
      >
        <input
          type="file"
          multiple
          class="picker"
          :accept="IMPORT_ACCEPT"
          :disabled="disabled"
          data-testid="cert-file-input"
          @change="onPick"
        >
        <span>{{ t('certs.upload.drop') }}</span>
        <n-text
          depth="3"
          class="crx-help"
        >{{ t('certs.upload.formats') }}</n-text>
      </label>
      <div
        v-if="files.length"
        class="chosen"
      >
        <n-tag
          v-for="(file, index) in files"
          :key="`${file.name}-${file.size}-${file.lastModified}`"
          closable
          :disabled="disabled"
          @close="remove(index)"
        >
          {{ file.name }} · {{ size(file.size) }}
        </n-tag>
      </div>
    </div>
  </n-form-item>
  <n-form-item
    :label="t('certs.upload.password')"
    :feedback="t('certs.upload.passwordHint')"
  >
    <n-input
      v-model:value="password"
      type="password"
      show-password-on="click"
      :disabled="disabled"
      :input-props="{ autocomplete: 'new-password' }"
      class="password"
    />
  </n-form-item>
</template>

<style scoped>
.files {
  display: flex;
  flex-direction: column;
  gap: var(--space-2);
  width: 100%;
}

.drop {
  position: relative;
  display: flex;
  flex-direction: column;
  align-items: center;
  gap: var(--space-1);
  padding: var(--space-5) var(--space-4);
  border: 1px dashed var(--ink-faint);
  border-radius: var(--radius-md);
  cursor: pointer;
  text-align: center;
}

.drop:focus-within {
  outline: 2px solid var(--accent);
  outline-offset: 2px;
}

.drop--active {
  border-color: var(--accent);
  background: var(--bg-200);
}

.drop--disabled {
  cursor: not-allowed;
  opacity: 0.6;
}

/* Visually hidden but focusable: the whole drop zone is its label. */
.picker {
  position: absolute;
  width: 1px;
  height: 1px;
  overflow: hidden;
  clip: rect(0 0 0 0);
  white-space: nowrap;
}

.chosen {
  display: flex;
  flex-wrap: wrap;
  gap: var(--space-2);
}

.password {
  max-width: 360px;
}
</style>
