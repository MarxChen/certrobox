import { useI18n } from 'vue-i18n'

import { outcomeKey } from './pushJobs'

export type ScopeValues = Record<string, string | number | boolean>

/** "label: value" pairs of a binding's scope, in the API's order; empty when it has none. */
export function scopeText(
  values: ScopeValues | null | undefined,
  label: (key: string) => string,
): string {
  return Object.entries(values ?? {})
    .map(([key, value]) => `${label(key)}: ${String(value)}`)
    .join(', ')
}

/**
 * A short service-with-scope text for narrow places such as the topology cards (M5 WP-2d
 * follow-up, owner request 2026-12-21): "Server Policy: policy_162", "SNI: SNI_a, Domain: .*".
 * The service name stands for the first field, so its label is left out; further fields keep
 * theirs. The first field is the binding's main one (scopes are stored as JSONB, which lists
 * shorter keys first: `sni` before `domain`). No scope: the service alone.
 */
export function shortScopedText(
  service: string,
  values: ScopeValues | null | undefined,
  label: (key: string) => string,
): string {
  const [first, ...rest] = Object.entries(values ?? {})
  if (!first) return service
  const parts = [String(first[1]), ...rest.map(([key, value]) => `${label(key)}: ${String(value)}`)]
  return `${service}: ${parts.join(', ')}`
}

/** Translated labels for push codes (kinds, services, outcomes, steps, codes); unknown codes
 * are shown as they are. */
export function usePushLabels() {
  const i18n = useI18n()

  function lookup(key: string, fallback: string): string {
    return i18n.te(key) ? i18n.t(key) : fallback
  }

  const service = (name: string) => lookup(`targets.services.${name}`, name)
  /** A binding's scope (M5 WP-1), e.g. "VDOM: root"; empty when it has none. */
  const scope = (values: ScopeValues | null | undefined) =>
    scopeText(values, (key) => lookup(`targets.fields.${key}`, key))

  return {
    kind: (kind: string) => lookup(`targets.kinds.${kind}`, kind),
    service,
    scope,
    /** The service with its scope, e.g. "SSL VPN (VDOM: root)", or just the service. */
    scoped: (name: string, values: ScopeValues | null | undefined) => {
      const text = scope(values)
      return text ? i18n.t('bindings.scoped', { service: service(name), scope: text }) : service(name)
    },
    /** The short form for narrow places, e.g. "Server Policy: policy_162" (shortScopedText). */
    scopedShort: (name: string, values: ScopeValues | null | undefined) =>
      shortScopedText(service(name), values, (key) => lookup(`targets.fields.${key}`, key)),
    outcome: (outcome: string) => lookup(`push.outcomes.${outcome}`, outcome),
    status: (status: string) => lookup(`push.statuses.${status}`, status),
    /** A job's badge text: its status while queued or running, else its result (M5 WP-3b:
     * "written, the device's setting confirms" for `binding_verified`). */
    result: (job: Parameters<typeof outcomeKey>[0]) => {
      const key = outcomeKey(job)
      return key === null
        ? lookup(`push.statuses.${job.status}`, job.status)
        : lookup(`push.outcomes.${key}`, key)
    },
    trigger: (trigger: string) => lookup(`push.triggers.${trigger}`, trigger),
    jobType: (jobType: string) => lookup(`push.jobTypes.${jobType}`, jobType),
    step: (step: string) => lookup(`push.steps.${step}`, step),
    /** A fixed reason code from the console, the agent or a Connector. */
    code: (code: string) => lookup(`push.codes.${code}`, code),
    warning: (code: string) => lookup(`push.warnings.${code}`, code),
  }
}
