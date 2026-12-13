<script setup lang="ts">
/**
 * A new inspection (M3 WP-6a; 02 section 5.1): online targets, one per line, or certificate
 * files with an optional private key. One result opens the result page; several (lines,
 * wildcards) open the history filtered to the batch (M3-Q27). Versions of the certificate
 * library are inspected from the certificate page (M3-Q29).
 */
import {
  NAlert,
  NButton,
  NCard,
  NForm,
  NFormItem,
  NInput,
  NSelect,
  NSpace,
  NTabPane,
  NTabs,
  NText,
  type SelectOption,
} from 'naive-ui'
import { computed, onMounted, ref } from 'vue'
import { useI18n } from 'vue-i18n'
import { useRouter } from 'vue-router'

import { ApiError } from '@/api/client'
import type { Finding, ImportOptions } from '@/api/certificates'
import {
  inspectionsApi,
  type BatchQueued,
  type InspectionOptions,
  type Owner,
} from '@/api/inspections'
import { sitesApi, tenantsApi, type Site, type Tenant } from '@/api/tenants'
import CertFileInput from '@/components/certs/CertFileInput.vue'
import PageHeader from '@/components/PageHeader.vue'
import FindingList from '@/components/certs/FindingList.vue'
import { checkUpload, rejectedFindings, uploadBody } from '@/composables/certificateCreate'
import { parseTargets } from '@/composables/inspections'
import { useApiError } from '@/composables/useApiError'
import { useAuthStore } from '@/stores/auth'

type Tab = 'online' | 'file'

/** The select value standing for "no tenant" (a platform-level inspection, M3-Q15). */
const PLATFORM = '__platform__'
/** FileInspectionCreate's password bound. */
const PASSWORD_MAX = 4096

const { t } = useI18n()
const router = useRouter()
const auth = useAuthStore()
const describe = useApiError()

const tab = ref<Tab>('online')
const targets = ref('')
const files = ref<File[]>([])
const password = ref('')
const tenantChoice = ref<string | null>(null)
const siteId = ref<string | null>(null)

const options = ref<InspectionOptions | null>(null)
const tenants = ref<Tenant[]>([])
const sites = ref<Site[]>([])
const submitting = ref(false)
const error = ref<string | null>(null)
const rejected = ref<Finding[] | null>(null)

const platform = computed(() => auth.isPlatform('inspect.run'))
const runnableTenants = computed(() =>
  tenants.value.filter((x) => auth.can('inspect.run', { tenantId: x.id })),
)
const chooseTenant = computed(() => platform.value || runnableTenants.value.length > 1)
const tenantOptions = computed<SelectOption[]>(() => [
  ...(platform.value ? [{ label: t('inspection.platformLevel'), value: PLATFORM }] : []),
  ...runnableTenants.value.map((x) => ({ label: x.name, value: x.id })),
])
/** The chosen tenant; null for the platform or when the API picks the only one. */
const tenantId = computed(() =>
  tenantChoice.value === null || tenantChoice.value === PLATFORM ? null : tenantChoice.value,
)
const siteOptions = computed<SelectOption[]>(() =>
  sites.value
    .filter((s) => tenantId.value === null || s.tenant_id === tenantId.value)
    .filter((s) => auth.can('inspect.run', { tenantId: s.tenant_id, siteId: s.id }))
    .map((s) => ({ label: s.name, value: s.id })),
)
/** A Site applies to a customer's results only. */
const showSites = computed(
  () => tenantChoice.value !== PLATFORM && (!chooseTenant.value || tenantId.value !== null),
)

const lines = computed(() => parseTargets(targets.value))
const ready = computed(() => {
  if (submitting.value) return false
  if (chooseTenant.value && tenantChoice.value === null) return false
  return tab.value === 'online' ? lines.value.length > 0 : files.value.length > 0
})

const targetsHint = computed(() =>
  t('inspection.targetsHint', {
    subdomains: (options.value?.wildcard_subdomains ?? []).join(t('common.listSeparator')),
    lines: options.value?.max_lines ?? '',
  }),
)

/** The import limits, in the shape the file checks before reading take. */
const fileLimits = computed<ImportOptions | null>(() =>
  options.value
    ? {
        private_key_upload_enabled: options.value.private_key_upload_enabled,
        max_bytes: options.value.file_max_bytes,
        max_files: options.value.file_max_files,
        max_certs: options.value.file_max_certs,
        password_max_length: PASSWORD_MAX,
      }
    : null,
)

function owner(): Owner {
  return { tenant_id: tenantId.value, site_id: showSites.value ? siteId.value : null }
}

/** The API's message, plus the lines or targets it names. */
function explain(e: unknown): string {
  const text = describe(e)
  if (!(e instanceof ApiError) || !e.detail) return text
  const sep = t('common.listSeparator')
  const badLines = e.detail.lines
  if (Array.isArray(badLines) && badLines.length) {
    return t('errors.withItems', {
      message: text,
      items: t('inspection.badLines', { lines: badLines.join(sep) }),
    })
  }
  const refused = e.detail.targets
  if (Array.isArray(refused) && refused.length) {
    return t('errors.withItems', {
      message: text,
      items: t('inspection.refused', { targets: refused.join(sep) }),
    })
  }
  return text
}

/** Null when the files fail the limits before they are read (`rejected` says why). */
async function send(): Promise<BatchQueued | null> {
  if (tab.value === 'online') return inspectionsApi.online(lines.value, owner())
  const problem = checkUpload(
    files.value.map((f) => f.size),
    password.value.length,
    fileLimits.value,
  )
  if (problem) {
    rejected.value = [problem]
    return null
  }
  return inspectionsApi.file(await uploadBody(files.value, password.value), owner())
}

async function submit(): Promise<void> {
  if (!ready.value) return
  submitting.value = true
  error.value = null
  rejected.value = null
  try {
    const batch = await send()
    const only = batch?.items.length === 1 ? batch.items[0] : undefined
    if (only) {
      await router.push({ name: 'inspection-result', params: { id: only.id } })
    } else if (batch) {
      await router.push({ name: 'inspections', query: { batch_id: batch.batch_id } })
    }
  } catch (e) {
    rejected.value = rejectedFindings(e, 'inspection_file_rejected')
    error.value = explain(e)
  } finally {
    // The password serves one request only.
    password.value = ''
    submitting.value = false
  }
}

onMounted(async () => {
  const [optionRows, tenantRows, siteRows] = await Promise.allSettled([
    inspectionsApi.options(),
    tenantsApi.list(),
    sitesApi.list(),
  ])
  if (optionRows.status === 'fulfilled') options.value = optionRows.value
  else error.value = describe(optionRows.reason)
  if (tenantRows.status === 'fulfilled') tenants.value = tenantRows.value
  if (siteRows.status === 'fulfilled') sites.value = siteRows.value
})
</script>

<template>
  <page-header :title="t('inspection.newTitle')" />
  <n-card>
    <n-text
      depth="3"
      class="crx-help intro"
    >
      {{ t('inspection.newIntro') }}
    </n-text>
    <n-form @submit.prevent="submit">
      <n-space
        :size="16"
        class="owner"
      >
        <n-form-item
          v-if="chooseTenant"
          :label="t('inspection.tenant')"
          required
        >
          <n-select
            v-model:value="tenantChoice"
            :options="tenantOptions"
            filterable
            class="field"
            @update:value="siteId = null"
          />
        </n-form-item>
        <n-form-item
          v-if="showSites && siteOptions.length"
          :label="t('inspection.site')"
        >
          <n-select
            v-model:value="siteId"
            :options="siteOptions"
            :placeholder="t('inspection.anySite')"
            clearable
            filterable
            class="field"
          />
        </n-form-item>
      </n-space>

      <n-tabs
        v-model:value="tab"
        type="line"
        animated
      >
        <n-tab-pane
          name="online"
          :tab="t('inspection.tabs.online')"
        >
          <n-form-item
            :label="t('inspection.targets')"
            :feedback="targetsHint"
          >
            <n-input
              v-model:value="targets"
              type="textarea"
              :autosize="{ minRows: 4, maxRows: 14 }"
              :placeholder="t('inspection.targetsPlaceholder')"
              :input-props="{ spellcheck: false, 'aria-label': t('inspection.targets') }"
              class="crx-mono"
            />
          </n-form-item>
        </n-tab-pane>
        <n-tab-pane
          name="file"
          :tab="t('inspection.tabs.file')"
        >
          <n-text
            depth="3"
            class="crx-help intro"
          >
            {{ t('inspection.fileIntro') }}
          </n-text>
          <n-alert
            v-if="options && !options.private_key_upload_enabled"
            type="warning"
            :show-icon="false"
            class="gap"
          >
            {{ t('inspection.keyDisabled') }}
          </n-alert>
          <n-text
            v-else
            depth="3"
            class="crx-help intro"
          >
            {{ t('inspection.keyHint') }}
          </n-text>
          <cert-file-input
            v-model:files="files"
            v-model:password="password"
            :disabled="submitting"
          />
        </n-tab-pane>
      </n-tabs>

      <n-alert
        v-if="error"
        type="error"
        :show-icon="false"
        class="gap"
      >
        {{ error }}
      </n-alert>
      <finding-list
        v-if="rejected && rejected.length"
        :findings="rejected"
        class="gap"
      />

      <!-- Page form buttons start at the left (Toolbar.md). -->
      <n-space class="form-actions">
        <n-button
          type="primary"
          attr-type="submit"
          :disabled="!ready"
          :loading="submitting"
        >
          {{ t('inspection.start') }}
        </n-button>
      </n-space>
    </n-form>
  </n-card>
</template>

<style scoped>
.form-actions {
  margin-top: var(--space-3);
}

.intro {
  display: block;
  margin-bottom: var(--space-3);
}

.owner {
  flex-wrap: wrap;
}

.field {
  width: 260px;
}

.gap {
  margin-bottom: var(--space-3);
}
</style>
