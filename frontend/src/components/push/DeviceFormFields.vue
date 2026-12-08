<script setup lang="ts">
/**
 * Form items built from a device kind's format (W4-e): text, number, switch, select, and a
 * password box for secrets (never filled in, no autofill). Labels come from
 * `targets.fields.<name>` when translated, else the schema's title.
 */
import { NFormItem, NInput, NInputNumber, NSelect, NSwitch } from 'naive-ui'
import { computed } from 'vue'
import { useI18n } from 'vue-i18n'

import type { FieldProblem, FieldValue, FormField } from '@/composables/targets'

const props = defineProps<{
  fields: readonly FormField[]
  /** Problems to show (only after the person tried to submit). */
  problems?: Partial<Record<string, FieldProblem>>
  /** Server errors name fields only; they are shown on those fields. */
  serverFields?: readonly string[]
}>()

const values = defineModel<Record<string, FieldValue>>({ required: true })

const i18n = useI18n()
const { t } = i18n
const te = (key: string) => i18n.te(key)

const label = (field: FormField) =>
  te(`targets.fields.${field.name}`) ? t(`targets.fields.${field.name}`) : field.title

const hint = (field: FormField) =>
  te(`targets.fieldHints.${field.name}`) ? t(`targets.fieldHints.${field.name}`) : undefined

const server = computed(() => new Set(props.serverFields ?? []))

function feedback(field: FormField): string | undefined {
  const problem = props.problems?.[field.name]
  if (problem) return t(`targets.problems.${problem}`)
  if (server.value.has(field.name)) return t('targets.problems.rejected')
  return hint(field)
}

function status(field: FormField): 'error' | undefined {
  return props.problems?.[field.name] || server.value.has(field.name) ? 'error' : undefined
}

function text(name: string): string {
  const value = values.value[name]
  return typeof value === 'string' ? value : ''
}

function number(name: string): number | null {
  const value = values.value[name]
  return typeof value === 'number' ? value : null
}

function set(name: string, value: FieldValue): void {
  values.value = { ...values.value, [name]: value }
}
</script>

<template>
  <n-form-item
    v-for="field in fields"
    :key="field.name"
    :label="label(field)"
    :required="field.required"
    :feedback="feedback(field)"
    :validation-status="status(field)"
  >
    <n-switch
      v-if="field.type === 'boolean'"
      :value="values[field.name] === true"
      @update:value="(v: boolean) => set(field.name, v)"
    />
    <n-input-number
      v-else-if="field.type === 'integer'"
      :value="number(field.name)"
      :min="field.minimum ?? undefined"
      :max="field.maximum ?? undefined"
      @update:value="(v: number | null) => set(field.name, v)"
    />
    <n-select
      v-else-if="field.type === 'select'"
      :value="text(field.name) || null"
      :options="field.options.map((o) => ({ label: o, value: o }))"
      @update:value="(v: string) => set(field.name, v)"
    />
    <n-input
      v-else-if="field.secret"
      :value="text(field.name)"
      type="password"
      show-password-on="click"
      :maxlength="field.maxLength ?? undefined"
      :input-props="{ autocomplete: 'new-password', spellcheck: false }"
      @update:value="(v: string) => set(field.name, v)"
    />
    <n-input
      v-else
      :value="text(field.name)"
      :maxlength="field.maxLength ?? undefined"
      :input-props="{ spellcheck: false }"
      @update:value="(v: string) => set(field.name, v)"
    />
  </n-form-item>
</template>
