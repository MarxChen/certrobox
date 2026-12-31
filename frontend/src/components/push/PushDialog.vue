<script setup lang="ts">
/**
 * "Push now" for one binding (M4 WP-4b): choose the version (default: the certificate's
 * current one) and, only when the person decides to, "accept that it cannot be rolled back"
 * (M4-Q15, W4-f; audited) or "force push": go on whatever the SSL Check says (M5 WP-4t; audited).
 * On success the page goes to the new job.
 */
import { NAlert, NButton, NCheckbox, NForm, NFormItem, NModal, NSelect, NSpace, NText } from 'naive-ui'
import { computed, ref, watch } from 'vue'
import { useI18n } from 'vue-i18n'
import { useRouter } from 'vue-router'

import { certificatesApi, type CertVersion } from '@/api/certificates'
import { pushApi, type PushBinding } from '@/api/pushJobs'
import ActionButton from '@/components/ActionButton.vue'
import ServerList from '@/components/push/ServerList.vue'
import SwitchField from '@/components/push/SwitchField.vue'
import { SERVER_SSL } from '@/composables/directServices'
import { MANAGEMENT_SERVICE } from '@/composables/pushJobs'
import { useApiError } from '@/composables/useApiError'
import { useLabels } from '@/composables/useLabels'
import { usePushLabels } from '@/composables/usePushLabels'
import { serversOf } from '@/composables/virtualServers'

const props = defineProps<{
  binding: PushBinding | null
  /** Pre-ticked when retrying a job refused with rollback_unavailable. */
  acceptNoRollback?: boolean
}>()
const show = defineModel<boolean>('show', { required: true })

const { t } = useI18n()
const router = useRouter()
const describe = useApiError()
const labels = useLabels()
const pushLabels = usePushLabels()

const versions = ref<CertVersion[]>([])
const versionId = ref<string | null>(null)
const accept = ref(false)
/** FortiADC (M5 WP-4m): the virtual servers this push changes together. */
const sharing = computed(() => {
  const servers = props.binding ? serversOf(props.binding).map((s) => s.id) : []
  return servers.length > 1 ? servers : null
})
/** M5 WP-4t: off every time the dialog opens (T-1); not for the management interface (T-6), nor
 * for a shared certificate, whose SSL Check never stops the push (M5 WP-4u). */
const force = ref(false)
const canForce = computed(
  () =>
    props.binding !== null &&
    props.binding.service !== MANAGEMENT_SERVICE &&
    sharing.value === null,
)
const loading = ref(false)
const sending = ref(false)
const error = ref<string | null>(null)

const versionOptions = computed(() =>
  versions.value.map((v) => ({
    label: t(v.is_current ? 'push.dialog.versionCurrent' : 'push.dialog.version', {
      no: v.version_no,
      date: labels.date(v.not_after),
    }),
    value: v.id,
  })),
)

watch(show, async (open) => {
  if (!open || !props.binding) return
  error.value = null
  accept.value = props.acceptNoRollback === true
  force.value = false
  versions.value = []
  versionId.value = null
  loading.value = true
  try {
    versions.value = await certificatesApi.versions(props.binding.certificate_id)
    versionId.value = versions.value.find((v) => v.is_current)?.id ?? versions.value[0]?.id ?? null
  } catch (e) {
    error.value = describe(e)
  } finally {
    loading.value = false
  }
})

async function send(): Promise<void> {
  if (!props.binding || versionId.value === null) return
  sending.value = true
  error.value = null
  try {
    const job = await pushApi.push(props.binding.id, {
      version_id: versionId.value,
      accept_no_rollback: accept.value,
      force: canForce.value && force.value,
    })
    show.value = false
    await router.push({ name: 'push-job-detail', params: { id: job.id } })
  } catch (e) {
    error.value = describe(e)
  } finally {
    sending.value = false
  }
}
</script>

<template>
  <n-modal
    v-model:show="show"
    preset="card"
    :title="t('push.dialog.title')"
    class="form-modal"
  >
    <n-form @submit.prevent="send">
      <n-text
        v-if="binding"
        depth="3"
        class="crx-help intro"
      >
        {{
          t('push.dialog.intro', {
            target: binding.target_name,
            service: pushLabels.placed(binding),
            certificate: binding.certificate_name,
          })
        }}
      </n-text>
      <n-alert
        v-if="sharing"
        type="info"
        :show-icon="false"
        class="gap"
      >
        <div class="sharing">
          <div>
            <div>{{ t(`push.dialog.${binding?.adds_entry ? 'sharedAdd' : 'shared'}`) }}</div>
            <server-list :servers="sharing" />
          </div>
          <div>
            <div>{{ t('push.dialog.sharedForce') }}</div>
            <div>{{ t('push.dialog.sharedCheck') }}</div>
          </div>
        </div>
      </n-alert>
      <n-alert
        v-if="binding?.service === SERVER_SSL"
        type="warning"
        :show-icon="false"
        class="gap"
      >
        {{ t('push.dialog.serverProfile') }}
      </n-alert>
      <n-alert
        v-if="error"
        type="error"
        :show-icon="false"
        class="gap"
      >
        {{ error }}
      </n-alert>
      <n-form-item
        :label="t('push.dialog.versionLabel')"
        required
      >
        <n-select
          v-model:value="versionId"
          :options="versionOptions"
          :loading="loading"
        />
      </n-form-item>
      <switch-field
        v-if="canForce"
        v-model:value="force"
        :label="t('push.dialog.force')"
        :hint="t('push.dialog.forceHint')"
      />
      <n-alert
        v-if="canForce && force"
        type="warning"
        :show-icon="false"
        class="gap"
      >
        {{ t('push.dialog.forceWarning') }}
      </n-alert>
      <n-form-item :show-label="false">
        <n-checkbox v-model:checked="accept">
          {{ t('push.dialog.acceptNoRollback') }}
        </n-checkbox>
      </n-form-item>
      <n-alert
        v-if="accept"
        type="warning"
        :show-icon="false"
        class="gap"
      >
        {{ t('push.dialog.acceptWarning') }}
      </n-alert>
      <n-text
        v-else
        depth="3"
        class="crx-help intro"
      >
        {{ t('push.dialog.acceptHint') }}
      </n-text>
      <n-space justify="end">
        <action-button @click="show = false">
          {{ t('common.cancel') }}
        </action-button>
        <n-button
          type="primary"
          attr-type="submit"
          :loading="sending"
          :disabled="versionId === null"
        >
          {{ t('push.dialog.submit') }}
        </n-button>
      </n-space>
    </n-form>
  </n-modal>
</template>

<style scoped>
.intro {
  display: block;
  margin-bottom: var(--space-3);
}

.sharing {
  display: flex;
  flex-direction: column;
  gap: var(--space-2);
}

.gap {
  margin-bottom: var(--space-3);
}
</style>
