<script setup lang="ts">
/**
 * Key and names of a self-signed certificate or a CSR (M2-Q12a / M2-Q12b). A certificate
 * also has its validity (1–825 days) and the optional clientAuth usage; serverAuth is always
 * included. The API checks the names (RFC 5280 lengths, DNS / IP syntax).
 */
import {
  NCheckbox,
  NFormItem,
  NGrid,
  NFormItemGi,
  NInput,
  NInputNumber,
  NSelect,
  type SelectOption,
} from 'naive-ui'
import { computed } from 'vue'
import { useI18n } from 'vue-i18n'

import { KEY_ALGORITHMS } from '@/api/certificates'
import {
  SUBJECT_FIELDS,
  SUBJECT_MAX,
  VALIDITY_MAX_DAYS,
  VALIDITY_MIN_DAYS,
  parseSan,
  type IssueForm,
} from '@/composables/certificateCreate'

const form = defineModel<IssueForm>('form', { required: true })
defineProps<{ certificate: boolean }>()

const { t } = useI18n()

const algorithmOptions = computed<SelectOption[]>(() =>
  KEY_ALGORITHMS.map((a) => ({ label: t(`certs.issue.algorithms.${a}`), value: a })),
)
const sanCount = computed(() => parseSan(form.value.san).length)
</script>

<template>
  <n-form-item :label="t('certs.issue.algorithm')">
    <n-select
      v-model:value="form.algorithm"
      :options="algorithmOptions"
      class="algorithm"
    />
  </n-form-item>
  <n-form-item
    :label="t('certs.san')"
    :feedback="t('certs.issue.sanHint', { n: sanCount })"
    required
  >
    <n-input
      v-model:value="form.san"
      type="textarea"
      :autosize="{ minRows: 3, maxRows: 10 }"
      :placeholder="t('certs.issue.sanPlaceholder')"
      class="crx-mono san"
      :input-props="{ spellcheck: false }"
    />
  </n-form-item>
  <n-grid
    cols="1 s:2 m:3"
    responsive="screen"
    :x-gap="16"
  >
    <n-form-item-gi
      v-for="field in SUBJECT_FIELDS"
      :key="field"
      :label="t(`certs.issue.subject.${field}`)"
    >
      <n-input
        v-model:value="form[field]"
        :maxlength="SUBJECT_MAX[field]"
        :placeholder="field === 'cn' ? t('certs.issue.cnPlaceholder') : ''"
      />
    </n-form-item-gi>
  </n-grid>
  <template v-if="certificate">
    <n-form-item
      :label="t('certs.issue.validityDays')"
      :feedback="t('certs.issue.validityHint', { min: VALIDITY_MIN_DAYS, max: VALIDITY_MAX_DAYS })"
    >
      <n-input-number
        v-model:value="form.validityDays"
        :min="VALIDITY_MIN_DAYS"
        :max="VALIDITY_MAX_DAYS"
        :precision="0"
        class="days"
      />
    </n-form-item>
    <n-form-item
      :label="t('certs.issue.usage')"
      :feedback="t('certs.issue.usageHint')"
    >
      <n-checkbox v-model:checked="form.clientAuth">
        {{ t('certs.issue.clientAuth') }}
      </n-checkbox>
    </n-form-item>
  </template>
</template>

<style scoped>
.algorithm {
  max-width: 280px;
}

.days {
  width: 160px;
}

.san {
  max-width: 720px;
}
</style>
