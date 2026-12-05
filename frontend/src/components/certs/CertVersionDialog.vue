<script setup lang="ts">
/**
 * A new version of an existing certificate (M2 WP-7b): import files, issue a self-signed
 * version, or create a renewal CSR. An imported certificate without a key is paired with the
 * pending CSR, else reuses an earlier version's key (M2-Q10, M2-Q12a). A new version becomes
 * current only when the certificate has none (M2-Q11).
 */
import { NAlert, NButton, NDivider, NForm, NModal, NSpace, NText } from 'naive-ui'
import { computed, ref, watch } from 'vue'
import { useI18n } from 'vue-i18n'

import {
  certificatesApi,
  type Certificate,
  type Finding,
  type ImportOptions,
} from '@/api/certificates'
import ActionButton from '@/components/ActionButton.vue'
import {
  checkUpload,
  issueFormFrom,
  issueFormReady,
  issueSpec,
  rejectedFindings,
  selfSignedSpec,
  uploadBody,
  useCertError,
  type CreateKind,
  type IssueForm,
} from '@/composables/certificateCreate'

import CertFileInput from './CertFileInput.vue'
import CsrPem from './CsrPem.vue'
import FindingList from './FindingList.vue'
import IssueSpecFields from './IssueSpecFields.vue'

const show = defineModel<boolean>('show', { required: true })
const props = defineProps<{
  kind: CreateKind
  certificate: Certificate
  /** Import options (upload switch and limits); null while unknown. */
  options: ImportOptions | null
}>()
const emit = defineEmits<{ changed: [] }>()

const { t } = useI18n()
const describe = useCertError()

interface Done {
  findings: Finding[]
  isCurrent: boolean
  versionNo: number | null
  csr: { id: string; pem: string } | null
}

const files = ref<File[]>([])
const password = ref('')
const issue = ref<IssueForm>(issueFormFrom(null))
const submitting = ref(false)
const error = ref<string | null>(null)
const rejected = ref<Finding[] | null>(null)
const done = ref<Done | null>(null)

const keyUploadOff = computed(
  () => props.kind === 'import' && props.options?.private_key_upload_enabled === false,
)
const ready = computed(() =>
  props.kind === 'import'
    ? files.value.length > 0
    : issueFormReady(issue.value, props.kind === 'self_signed'),
)

// Each opening starts over, from the current version's names for a renewal.
watch(show, (open) => {
  if (!open) return
  files.value = []
  password.value = ''
  issue.value = issueFormFrom(props.certificate.current_version)
  error.value = null
  rejected.value = null
  done.value = null
})

async function create(): Promise<Done> {
  const id = props.certificate.id
  if (props.kind === 'csr') {
    const result = await certificatesApi.createCsr(id, issueSpec(issue.value))
    return { findings: [], isCurrent: false, versionNo: null, csr: { id: result.csr.id, pem: result.pem } }
  }
  const result =
    props.kind === 'self_signed'
      ? await certificatesApi.createSelfSignedVersion(id, selfSignedSpec(issue.value))
      : await certificatesApi.createVersion(id, await uploadBody(files.value, password.value))
  return {
    findings: result.findings,
    isCurrent: result.version.is_current,
    versionNo: result.version.version_no,
    csr: null,
  }
}

async function submit(): Promise<void> {
  if (!ready.value || submitting.value) return
  error.value = null
  rejected.value = null
  if (props.kind === 'import') {
    const problem = checkUpload(
      files.value.map((f) => f.size),
      password.value.length,
      props.options,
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
    emit('changed')
  } catch (e) {
    rejected.value = rejectedFindings(e)
    if (rejected.value === null) error.value = describe(e)
  } finally {
    password.value = ''
    submitting.value = false
  }
}

const doneText = computed(() => {
  const d = done.value
  if (!d) return ''
  if (d.csr) return t('certs.version.doneCsr')
  return d.isCurrent
    ? t('certs.version.doneCurrent', { no: d.versionNo })
    : t('certs.version.done', { no: d.versionNo })
})
</script>

<template>
  <n-modal
    v-model:show="show"
    preset="card"
    :title="t(`certs.version.titles.${kind}`, { name: certificate.name })"
    :style="{ width: 'min(760px, calc(100vw - 32px))' }"
    :mask-closable="!submitting"
  >
    <template v-if="done">
      <n-alert
        type="success"
        :show-icon="false"
        class="gap"
      >
        {{ doneText }}
      </n-alert>
      <template v-if="done.findings.length">
        <n-divider title-placement="left">
          {{ t('certs.create.findings') }}
        </n-divider>
        <finding-list :findings="done.findings" />
      </template>
      <template v-if="done.csr">
        <csr-pem
          :pem="done.csr.pem"
          :certificate-id="certificate.id"
          :csr-id="done.csr.id"
        />
        <n-text
          depth="3"
          class="crx-help next"
        >
          {{ t('certs.csr.nextStep') }}
        </n-text>
      </template>
      <n-space
        justify="end"
        class="actions"
      >
        <n-button
          type="primary"
          @click="show = false"
        >
          {{ t('common.close') }}
        </n-button>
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
        {{ t(`certs.version.intro.${kind}`) }}
      </n-text>
      <n-alert
        v-if="keyUploadOff"
        type="info"
        :show-icon="false"
        class="gap"
      >
        {{ t('certs.version.keyUploadOff') }}
      </n-alert>
      <cert-file-input
        v-if="kind === 'import'"
        v-model:files="files"
        v-model:password="password"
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
      <n-space
        justify="end"
        class="actions"
      >
        <action-button @click="show = false">
          {{ t('common.cancel') }}
        </action-button>
        <n-button
          type="primary"
          attr-type="submit"
          :loading="submitting"
          :disabled="!ready"
        >
          {{ t(`certs.version.submit.${kind}`) }}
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
