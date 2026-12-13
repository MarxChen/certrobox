<script setup lang="ts">
/**
 * A new certificate (M2 WP-7b; design v5 A1 / A2): import files with the private key, a
 * self-signed certificate, or a CSR whose signed certificate is imported later. A rejected
 * import lists every reason and stores nothing; an accepted one lists its warnings.
 */
import {
  NAlert,
  NButton,
  NCard,
  NDivider,
  NForm,
  NFormItem,
  NInput,
  NInputNumber,
  NSelect,
  NSpace,
  NText,
  type SelectOption,
} from 'naive-ui'
import { computed, onMounted, ref, watch } from 'vue'
import { useI18n } from 'vue-i18n'
import { useRouter } from 'vue-router'

import {
  certificatesApi,
  type Certificate,
  type Finding,
  type ImportOptions,
  type NewCertificate,
} from '@/api/certificates'
import { sitesApi, tenantsApi, type Site, type Tenant } from '@/api/tenants'
import ActionButton from '@/components/ActionButton.vue'
import PageHeader from '@/components/PageHeader.vue'
import CertFileInput from '@/components/certs/CertFileInput.vue'
import CsrPem from '@/components/certs/CsrPem.vue'
import FindingList from '@/components/certs/FindingList.vue'
import IssueSpecFields from '@/components/certs/IssueSpecFields.vue'
import {
  checkUpload,
  emptyIssueForm,
  issueFormReady,
  issueSpec,
  rejectedFindings,
  selfSignedSpec,
  uploadBody,
  useCertError,
  type CreateKind,
  type IssueForm,
} from '@/composables/certificateCreate'
import { useAuthStore } from '@/stores/auth'

const props = defineProps<{ kind: CreateKind }>()

const { t } = useI18n()
const router = useRouter()
const auth = useAuthStore()
const describe = useCertError()

interface MetaForm {
  tenant_id: string | null
  name: string
  tags: string[]
  site_ids: string[]
  expiry_notify_days: number | null
}

interface Done {
  certificate: Certificate
  findings: Finding[]
  csr: { id: string; pem: string } | null
}

const tenants = ref<Tenant[]>([])
const sites = ref<Site[]>([])
const options = ref<ImportOptions | null>(null)
const meta = ref<MetaForm>(emptyMeta())
const files = ref<File[]>([])
const password = ref('')
const issue = ref<IssueForm>(emptyIssueForm())
const submitting = ref(false)
const error = ref<string | null>(null)
const rejected = ref<Finding[] | null>(null)
const done = ref<Done | null>(null)

function emptyMeta(): MetaForm {
  return { tenant_id: null, name: '', tags: [], site_ids: [], expiry_notify_days: null }
}

/** Tenants this account may create certificates in. */
const writableTenants = computed(() =>
  tenants.value.filter((x) => auth.can('cert.write', { tenantId: x.id })),
)
const chooseTenant = computed(
  () => auth.isPlatform('cert.write') || writableTenants.value.length > 1,
)
const tenantOptions = computed<SelectOption[]>(() =>
  writableTenants.value.map((x) => ({ label: x.name, value: x.id })),
)
const tenantId = computed(
  () => meta.value.tenant_id ?? (chooseTenant.value ? null : (writableTenants.value[0]?.id ?? null)),
)
const siteOptions = computed<SelectOption[]>(() =>
  sites.value
    // Without a readable tenant list (Site roles), the Sites the API returned are all theirs.
    .filter((s) => (tenantId.value === null ? !chooseTenant.value : s.tenant_id === tenantId.value))
    .filter((s) => auth.can('cert.write', { tenantId: s.tenant_id, siteId: s.id }))
    .map((s) => ({ label: s.name, value: s.id })),
)

const uploadDisabled = computed(
  () => props.kind === 'import' && options.value?.private_key_upload_enabled === false,
)
const ready = computed(() => {
  if (!meta.value.name.trim()) return false
  if (chooseTenant.value && !meta.value.tenant_id) return false
  if (props.kind === 'import') return files.value.length > 0 && !uploadDisabled.value
  return issueFormReady(issue.value, props.kind === 'self_signed')
})

watch(
  () => meta.value.tenant_id,
  () => {
    meta.value.site_ids = []
  },
)

function newCertificate(): NewCertificate {
  const m = meta.value
  return {
    tenant_id: m.tenant_id,
    name: m.name.trim(),
    tags: m.tags.map((tag) => tag.trim()).filter(Boolean),
    site_ids: m.site_ids,
    expiry_notify_days: m.expiry_notify_days,
  }
}

async function create(): Promise<Done> {
  const base = newCertificate()
  if (props.kind === 'self_signed') {
    const result = await certificatesApi.createSelfSigned({ ...base, ...selfSignedSpec(issue.value) })
    return { certificate: result.certificate, findings: result.findings, csr: null }
  }
  if (props.kind === 'csr') {
    const result = await certificatesApi.createWithCsr({ ...base, ...issueSpec(issue.value) })
    return {
      certificate: result.certificate,
      findings: [],
      csr: { id: result.csr.id, pem: result.pem },
    }
  }
  const body = await uploadBody(files.value, password.value)
  const result = await certificatesApi.create({ ...base, ...body })
  return { certificate: result.certificate, findings: result.findings, csr: null }
}

async function submit(): Promise<void> {
  if (!ready.value || submitting.value) return
  error.value = null
  rejected.value = null
  if (props.kind === 'import') {
    const problem = checkUpload(
      files.value.map((f) => f.size),
      password.value.length,
      options.value,
    )
    if (problem) {
      rejected.value = [problem]
      return
    }
  }
  submitting.value = true
  try {
    done.value = await create()
    files.value = []
  } catch (e) {
    rejected.value = rejectedFindings(e)
    if (rejected.value === null) error.value = describe(e)
  } finally {
    // The password serves one request only.
    password.value = ''
    submitting.value = false
  }
}

function again(): void {
  const keep = meta.value.tenant_id
  done.value = null
  meta.value = { ...emptyMeta(), tenant_id: keep }
  issue.value = emptyIssueForm()
  files.value = []
  password.value = ''
  error.value = null
  rejected.value = null
}

function openCreated(): void {
  if (done.value) {
    void router.push({ name: 'certificate-detail', params: { id: done.value.certificate.id } })
  }
}

function cancel(): void {
  void router.push({ name: 'certificates' })
}

onMounted(async () => {
  const [tenantRows, siteRows, importOptions] = await Promise.allSettled([
    tenantsApi.list(),
    sitesApi.list(),
    props.kind === 'import' ? certificatesApi.importOptions() : Promise.resolve(null),
  ])
  if (tenantRows.status === 'fulfilled') tenants.value = tenantRows.value
  if (siteRows.status === 'fulfilled') sites.value = siteRows.value
  if (importOptions.status === 'fulfilled') options.value = importOptions.value
  else error.value = describe(importOptions.reason)
})
</script>

<template>
  <page-header :title="t(`certs.create.titles.${kind}`)" />
  <n-card>
    <template v-if="done">
      <n-alert
        type="success"
        :show-icon="false"
        class="gap"
      >
        {{ t(`certs.create.done.${kind}`, { name: done.certificate.name }) }}
      </n-alert>
      <template v-if="done.findings.length">
        <n-divider title-placement="left">
          {{ t('certs.create.findings') }}
        </n-divider>
        <finding-list :findings="done.findings" />
      </template>
      <template v-if="done.csr">
        <n-divider title-placement="left">
          {{ t('certs.csr.pem') }}
        </n-divider>
        <csr-pem
          :pem="done.csr.pem"
          :certificate-id="done.certificate.id"
          :csr-id="done.csr.id"
        />
        <n-text
          depth="3"
          class="crx-help next"
        >
          {{ t('certs.csr.nextStep') }}
        </n-text>
      </template>
      <!-- Page form buttons start at the left, the main one first (Toolbar.md). -->
      <n-space class="actions">
        <n-button
          type="primary"
          @click="openCreated"
        >
          {{ t('certs.create.open') }}
        </n-button>
        <action-button @click="again">
          {{ t('certs.create.again') }}
        </action-button>
      </n-space>
    </template>

    <n-form
      v-else
      @submit.prevent="submit"
    >
      <n-text
        depth="3"
        class="crx-help intro"
      >
        {{ t(`certs.create.intro.${kind}`) }}
      </n-text>
      <n-alert
        v-if="uploadDisabled"
        type="warning"
        :show-icon="false"
        class="gap"
      >
        {{ t('certs.create.keyUploadDisabled') }}
      </n-alert>

      <n-divider title-placement="left">
        {{ t('certs.create.basics') }}
      </n-divider>
      <n-form-item
        v-if="chooseTenant"
        :label="t('certs.columns.tenant')"
        required
      >
        <n-select
          v-model:value="meta.tenant_id"
          :options="tenantOptions"
          filterable
          class="field"
        />
      </n-form-item>
      <n-form-item
        :label="t('certs.columns.name')"
        :feedback="t('certs.create.nameHint')"
        required
      >
        <n-input
          v-model:value="meta.name"
          :maxlength="200"
          class="field"
        />
      </n-form-item>
      <n-form-item
        :label="t('certs.columns.sites')"
        :feedback="t('certs.sitesHint')"
      >
        <n-select
          v-model:value="meta.site_ids"
          multiple
          filterable
          :options="siteOptions"
          :placeholder="t('certs.shared')"
          class="field"
        />
      </n-form-item>
      <n-form-item :label="t('certs.columns.tags')">
        <n-select
          v-model:value="meta.tags"
          multiple
          filterable
          tag
          :options="[]"
          :show-arrow="false"
          :placeholder="t('certs.tagsHint')"
          class="field"
        />
      </n-form-item>
      <n-form-item
        :label="t('certs.notifyDays')"
        :feedback="t('certs.notifyDaysHint')"
      >
        <n-input-number
          v-model:value="meta.expiry_notify_days"
          :min="1"
          :max="3650"
          clearable
          class="days"
        />
      </n-form-item>

      <n-divider title-placement="left">
        {{ t(`certs.create.sections.${kind}`) }}
      </n-divider>
      <cert-file-input
        v-if="kind === 'import'"
        v-model:files="files"
        v-model:password="password"
        :disabled="uploadDisabled"
      />
      <issue-spec-fields
        v-else
        v-model:form="issue"
        :certificate="kind === 'self_signed'"
      />

      <n-alert
        v-if="rejected"
        type="error"
        :show-icon="false"
        :title="t('certs.create.rejected')"
        class="gap"
      >
        <finding-list :findings="rejected" />
      </n-alert>
      <n-alert
        v-if="error"
        type="error"
        :show-icon="false"
        class="gap"
      >
        {{ error }}
      </n-alert>

      <n-space class="actions">
        <n-button
          type="primary"
          attr-type="submit"
          :loading="submitting"
          :disabled="!ready"
        >
          {{ t(`certs.create.submit.${kind}`) }}
        </n-button>
        <action-button @click="cancel">
          {{ t('common.cancel') }}
        </action-button>
      </n-space>
    </n-form>
  </n-card>
</template>

<style scoped>
.intro {
  display: block;
  margin-bottom: var(--space-3);
}

.field {
  max-width: 480px;
}

.days {
  width: 160px;
}

.gap {
  margin-bottom: var(--space-3);
}

.next {
  display: block;
  margin-top: var(--space-3);
}

.actions {
  margin-top: var(--space-4);
}
</style>
