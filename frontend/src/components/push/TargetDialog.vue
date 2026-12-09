<script setup lang="ts">
/**
 * Create or edit a push target (M4 WP-4a). The kind is chosen once (its parameters and
 * credential differ, so the API does not change it); its parameters are built from the kind's
 * format (W4-e). The credential is set separately, on the target page.
 */
import { NAlert, NButton, NForm, NFormItem, NInput, NInputNumber, NModal, NSelect, NSpace } from 'naive-ui'
import { computed, ref, watch } from 'vue'
import { useI18n } from 'vue-i18n'

import { ApiError } from '@/api/client'
import { targetsApi, type DeviceKind, type Target } from '@/api/targets'
import type { Site } from '@/api/tenants'
import ActionButton from '@/components/ActionButton.vue'
import DeviceFormFields from '@/components/push/DeviceFormFields.vue'
import {
  initialValues,
  problems,
  schemaFields,
  isIpLiteral,
  toBody,
  type FieldValue,
} from '@/composables/targets'
import { useApiError } from '@/composables/useApiError'

const props = defineProps<{
  /** Null: a new target. */
  target: Target | null
  kinds: readonly DeviceKind[]
  /** Sites the person may manage targets in. */
  sites: readonly Site[]
  /** Tenant names, to tell Sites of different tenants apart. */
  tenantNames: ReadonlyMap<string, string>
}>()

const show = defineModel<boolean>('show', { required: true })
const emit = defineEmits<{ saved: [target: Target] }>()

const { t } = useI18n()
const describe = useApiError()

interface Form {
  kind: string | null
  site_id: string | null
  name: string
  host: string
  port: number | null
  ip: string
}

const form = ref<Form>({ kind: null, site_id: null, name: '', host: '', port: null, ip: '' })
const params = ref<Record<string, FieldValue>>({})
const tried = ref(false)
const saving = ref(false)
const error = ref<string | null>(null)
const serverFields = ref<string[]>([])

const kind = computed(() => props.kinds.find((k) => k.kind === form.value.kind) ?? null)
const fields = computed(() => schemaFields(kind.value?.params))
const paramProblems = computed(() => (tried.value ? problems(fields.value, params.value) : {}))

const manyTenants = computed(() => new Set(props.sites.map((s) => s.tenant_id)).size > 1)
const kindOptions = computed(() =>
  props.kinds.map((k) => ({ label: t(`targets.kinds.${k.kind}`), value: k.kind })),
)
const siteOptions = computed(() =>
  props.sites.map((s) => ({
    label: manyTenants.value ? `${props.tenantNames.get(s.tenant_id) ?? ''} / ${s.name}` : s.name,
    value: s.id,
  })),
)

function reset(): void {
  const current = props.target
  form.value = current
    ? {
        kind: current.kind,
        site_id: current.site_id,
        name: current.name,
        host: current.host,
        port: current.port,
        ip: current.ip ?? '',
      }
    : {
        kind: props.kinds.length === 1 ? (props.kinds[0]?.kind ?? null) : null,
        site_id: props.sites.length === 1 ? (props.sites[0]?.id ?? null) : null,
        name: '',
        host: '',
        port: null,
        ip: '',
      }
  params.value = initialValues(fields.value, current?.params ?? {})
  tried.value = false
  error.value = null
  serverFields.value = []
}

watch(show, (open) => {
  if (open) reset()
})

// A different kind has different parameters.
watch(
  () => form.value.kind,
  () => {
    if (!props.target) params.value = initialValues(fields.value)
  },
)

const hostIsIp = computed(() => isIpLiteral(form.value.host))

const ready = computed(
  () =>
    form.value.kind !== null &&
    form.value.site_id !== null &&
    form.value.name.trim() !== '' &&
    form.value.host.trim() !== '',
)

async function save(): Promise<void> {
  tried.value = true
  serverFields.value = []
  error.value = null
  if (!ready.value || Object.keys(paramProblems.value).length > 0) return
  const kindName = form.value.kind
  const siteId = form.value.site_id
  if (kindName === null || siteId === null) return
  saving.value = true
  try {
    const common = {
      site_id: siteId,
      name: form.value.name.trim(),
      host: form.value.host.trim(),
      // A host that is an IP needs no registered IP (WP-4c; the API drops it too).
      ip: hostIsIp.value ? null : form.value.ip.trim() || null,
      params: toBody(fields.value, params.value),
    }
    const saved = props.target
      ? await targetsApi.update(props.target.id, {
          ...common,
          ...(form.value.port !== null ? { port: form.value.port } : {}),
        })
      : await targetsApi.create({ ...common, kind: kindName, port: form.value.port })
    show.value = false
    emit('saved', saved)
  } catch (e) {
    if (e instanceof ApiError && e.code === 'target_params_invalid') {
      serverFields.value = [...e.items]
      error.value = t('errors.target_params_invalid')
    } else {
      error.value = describe(e)
    }
  } finally {
    saving.value = false
  }
}
</script>

<template>
  <n-modal
    v-model:show="show"
    preset="card"
    :title="target ? t('targets.edit') : t('targets.create')"
    class="form-modal"
  >
    <n-form @submit.prevent="save">
      <n-alert
        v-if="error"
        type="error"
        :show-icon="false"
        class="gap"
      >
        {{ error }}
      </n-alert>
      <n-form-item
        :label="t('targets.kind')"
        required
        :feedback="target ? t('targets.kindFixed') : undefined"
      >
        <n-select
          v-model:value="form.kind"
          :options="kindOptions"
          :disabled="target !== null"
          :placeholder="t('targets.kindPlaceholder')"
        />
      </n-form-item>
      <n-form-item
        :label="t('targets.site')"
        required
      >
        <n-select
          v-model:value="form.site_id"
          :options="siteOptions"
          filterable
        />
      </n-form-item>
      <n-form-item
        :label="t('targets.name')"
        required
      >
        <n-input
          v-model:value="form.name"
          :maxlength="200"
        />
      </n-form-item>
      <n-form-item
        :label="t('targets.host')"
        required
        :feedback="t('targets.hostHint')"
      >
        <n-input
          v-model:value="form.host"
          :maxlength="253"
          :input-props="{ spellcheck: false }"
        />
      </n-form-item>
      <n-form-item
        :label="t('targets.port')"
        :feedback="kind ? t('targets.portHint', { port: kind.default_port }) : undefined"
      >
        <n-input-number
          v-model:value="form.port"
          :min="1"
          :max="65535"
          :placeholder="kind ? String(kind.default_port) : ''"
        />
      </n-form-item>
      <n-form-item
        v-if="!hostIsIp"
        :label="t('targets.ip')"
        :feedback="t('targets.ipHint')"
      >
        <n-input
          v-model:value="form.ip"
          :maxlength="64"
          :input-props="{ spellcheck: false }"
        />
      </n-form-item>
      <device-form-fields
        v-model="params"
        :fields="fields"
        :problems="paramProblems"
        :server-fields="serverFields"
      />
      <n-space justify="end">
        <action-button @click="show = false">
          {{ t('common.cancel') }}
        </action-button>
        <n-button
          type="primary"
          attr-type="submit"
          :loading="saving"
          :disabled="!ready"
        >
          {{ target ? t('common.save') : t('common.create') }}
        </n-button>
      </n-space>
    </n-form>
  </n-modal>
</template>

<style scoped>
.gap {
  margin-bottom: var(--space-3);
}
</style>
