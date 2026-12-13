<script setup lang="ts">
import { NAlert, NButton, NInput, NSpace, NText, useMessage } from 'naive-ui'
import { computed, onMounted } from 'vue'
import { useI18n } from 'vue-i18n'
import { useRouter } from 'vue-router'

import ActionButton from '@/components/ActionButton.vue'
import { useApiError } from '@/composables/useApiError'
import { useConfirmDialog } from '@/composables/useConfirmDialog'
import { useTrustedIpEditor, type TrustedIpSource } from '@/composables/useTrustedIpEditor'
import { useAuthStore } from '@/stores/auth'

const props = defineProps<{
  source: TrustedIpSource
  /** Text shown when the list cannot be edited. */
  readOnlyHint?: string
}>()

const { t } = useI18n()
const confirm = useConfirmDialog()
const message = useMessage()
const router = useRouter()
const auth = useAuthStore()
const describe = useApiError()

function confirmLockout(clientIp: string | null): Promise<boolean> {
  return new Promise((resolve) => {
    confirm({
      danger: true,
      title: t('trustedIp.lockoutTitle'),
      content: t('trustedIp.lockoutBody', { ip: clientIp ?? t('trustedIp.unknownIp') }),
      positiveText: t('trustedIp.lockoutConfirm'),
      negativeText: t('trustedIp.cancel'),
      onPositiveClick: () => resolve(true),
      onNegativeClick: () => resolve(false),
      onClose: () => resolve(false),
      onMaskClick: () => resolve(false),
    })
  })
}

const editor = useTrustedIpEditor(props.source, confirmLockout)
const { list, rows, busy, canAdd } = editor
const errorText = computed(() => (editor.error.value ? describe(editor.error.value) : null))

async function save(): Promise<void> {
  const outcome = await editor.save()
  if (outcome === 'saved' || outcome === 'locked_out') message.success(t('trustedIp.saved'))
  if (outcome === 'locked_out') {
    // This session is now outside the list; the next request will be refused.
    auth.clear()
    await router.replace({ name: 'login' })
  }
}

onMounted(editor.reload)
</script>

<template>
  <div class="editor">
    <n-text
      depth="3"
      class="crx-help"
    >
      {{ t('trustedIp.description') }}
    </n-text>
    <n-text v-if="list">
      {{ t('trustedIp.currentIp', { ip: list.client_ip ?? t('trustedIp.unknownIp') }) }}
      · {{ t('trustedIp.limit', { max: list.max_entries }) }}
    </n-text>
    <n-alert
      v-if="errorText"
      type="error"
      :show-icon="false"
    >
      {{ errorText }}
    </n-alert>

    <template v-if="list && !list.can_edit">
      <n-alert
        type="info"
        :show-icon="false"
      >
        {{ readOnlyHint ?? t('trustedIp.readOnly') }}
      </n-alert>
      <n-text
        v-if="!list.entries.length"
        depth="3"
        class="crx-help"
      >
        {{ t('trustedIp.empty') }}
      </n-text>
      <n-space
        v-else
        vertical
        size="small"
      >
        <n-text
          v-for="entry in list.entries"
          :key="entry.id"
        >
          <code class="crx-mono">{{ entry.network }}</code>
          <span v-if="entry.note"> — {{ entry.note }}</span>
        </n-text>
      </n-space>
    </template>

    <template v-else-if="list">
      <n-text
        v-if="!rows.length"
        depth="3"
        class="crx-help"
      >
        {{ t('trustedIp.empty') }}
      </n-text>
      <div
        v-for="(row, index) in rows"
        :key="`row-${index}`"
        class="ip-row"
      >
        <n-input
          v-model:value="row.network"
          :placeholder="t('trustedIp.network')"
          class="ip-network"
        />
        <n-input
          v-model:value="row.note"
          :placeholder="t('trustedIp.note')"
          :maxlength="200"
          class="ip-note"
        />
        <action-button
          danger
          @click="editor.removeRow(index)"
        >
          {{ t('trustedIp.remove') }}
        </action-button>
      </div>
      <n-space>
        <action-button
          :disabled="!canAdd"
          @click="editor.addRow()"
        >
          {{ t('trustedIp.add') }}
        </action-button>
        <action-button
          v-if="list.client_ip"
          :disabled="!canAdd"
          @click="editor.addRow(list.client_ip)"
        >
          {{ t('trustedIp.addCurrent') }}
        </action-button>
        <n-button
          type="primary"
          :loading="busy"
          @click="save"
        >
          {{ t('trustedIp.save') }}
        </n-button>
      </n-space>
    </template>
  </div>
</template>

<style scoped>
.editor {
  display: flex;
  flex-direction: column;
  gap: var(--space-3);
}

.ip-row {
  display: flex;
  flex-wrap: wrap;
  gap: var(--space-2);
  align-items: center;
}

.ip-network {
  flex: 0 1 240px;
  min-width: 180px;
}

.ip-note {
  flex: 1 1 200px;
}
</style>
