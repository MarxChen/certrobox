import { useI18n } from 'vue-i18n'

/** Translated labels for push codes (kinds, services, outcomes, steps, codes); unknown codes
 * are shown as they are. */
export function usePushLabels() {
  const i18n = useI18n()

  function lookup(key: string, fallback: string): string {
    return i18n.te(key) ? i18n.t(key) : fallback
  }

  return {
    kind: (kind: string) => lookup(`targets.kinds.${kind}`, kind),
    service: (service: string) => lookup(`targets.services.${service}`, service),
    outcome: (outcome: string) => lookup(`push.outcomes.${outcome}`, outcome),
    status: (status: string) => lookup(`push.statuses.${status}`, status),
    trigger: (trigger: string) => lookup(`push.triggers.${trigger}`, trigger),
    jobType: (jobType: string) => lookup(`push.jobTypes.${jobType}`, jobType),
    step: (step: string) => lookup(`push.steps.${step}`, step),
    /** A fixed reason code from the console, the agent or a Connector. */
    code: (code: string) => lookup(`push.codes.${code}`, code),
    warning: (code: string) => lookup(`push.warnings.${code}`, code),
  }
}
