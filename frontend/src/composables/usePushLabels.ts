import { useI18n } from 'vue-i18n'

import type { KnownCertificate } from '@/api/targets'

import { outcomeKey } from './pushJobs'
import { serverText } from './targets'
import { BY_VIRTUAL_SERVER, serversOf, shownScope, type Placed } from './virtualServers'

export type ScopeValues = Record<string, string | number | boolean>

/** Scope keys that say where on the device (FortiWeb ADOM, FortiGate VDOM), not what. */
const LOCATION_KEYS = new Set(['adom', 'vdom'])

/** A scope's fields in the API's order, except that where the place is (`adom`, `vdom`) comes
 * after the other fields (M5 WP-2i); a scope of only a VDOM stays as it is. */
function scopeEntries(values: ScopeValues | null | undefined): [string, ScopeValues[string]][] {
  const entries = Object.entries(values ?? {})
  const main = entries.filter(([key]) => !LOCATION_KEYS.has(key))
  return main.length > 0
    ? [...main, ...entries.filter(([key]) => LOCATION_KEYS.has(key))]
    : entries
}

/** "label: value" pairs of a binding's scope (scopeEntries order); empty when it has none,
 * e.g. "Server Policy name: policy_162, ADOM: adom-a". */
export function scopeText(
  values: ScopeValues | null | undefined,
  label: (key: string) => string,
): string {
  return scopeEntries(values)
    .map(([key, value]) => `${label(key)}: ${String(value)}`)
    .join(', ')
}

/**
 * A short service-with-scope text for narrow places such as the topology cards (M5 WP-2d
 * follow-up, owner request 2026-12-21): "Server Policy: policy_162", "SNI: SNI_a, Domain: .*".
 * The service name stands for the first field, so its label is left out; further fields keep
 * theirs. The first field is the binding's main one (scopes are stored as JSONB, which lists
 * shorter keys first: `sni` before `domain`). Where the place is (`adom`, `vdom`) comes last
 * when there is more ("Server Policy: policy_162, ADOM: adom-a", M5 WP-2i); a scope of only
 * a VDOM keeps it as the main field ("SSL VPN: root"). No scope: the service alone.
 */
export function shortScopedText(
  service: string,
  values: ScopeValues | null | undefined,
  label: (key: string) => string,
): string {
  const [first, ...rest] = scopeEntries(values)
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
  const scoped = (name: string, text: string) =>
    i18n.t('bindings.scoped', { service: service(name), scope: text })
  /** A FortiADC place: its virtual servers, and which member when it is not the first (SNI); the
   * certificate group when the last read does not tell. */
  function place(item: Placed): string {
    const { member } = shownScope(item.scope)
    if (serversOf(item).length === 0) return scope(shownScope(item.scope))
    const names = (item.usage?.used_by ?? []).map(serverText).join(i18n.t('common.listSeparator'))
    return member === undefined
      ? names
      : `${names} · ${i18n.t('bindings.virtualServer.member', { member })}`
  }

  return {
    kind: (kind: string) => lookup(`targets.kinds.${kind}`, kind),
    service,
    scope,
    place,
    /** Where a binding or a job is: the service with its scope, e.g. "SSL VPN (VDOM: root)", or
     * just the service. FortiADC (M5 WP-4j, WP-4l): the virtual servers when the last read tells
     * them, "Virtual Server (www-vs (root))"; else the certificate group. */
    placed: (item: Placed) => {
      const text = item.service === BY_VIRTUAL_SERVER ? place(item) : scope(item.scope)
      return text ? scoped(item.service, text) : service(item.service)
    },
    /** FortiADC (M5 WP-4l): one text per virtual server, for a list that has the VDOM and the
     * address beside it: "Virtual Server (www-vs)". Empty when the last read tells none. */
    placedServers: (item: Placed) => serversOf(item).map((s) => scoped(item.service, s.name)),
    /** FortiADC's "Client SNI Required" (M5 WP-4l). */
    clientSni: (required: boolean | null) =>
      required === null
        ? i18n.t('common.none')
        : i18n.t(`bindings.virtualServer.clientSni.${required ? 'enabled' : 'disabled'}`),
    /** A certificate on the device as the library knows it: "www.example.com (version 3)". */
    knownCertificate: (known: KnownCertificate) =>
      known.version_no === null
        ? known.certificate_name
        : i18n.t('bindings.inventory.knownVersion', {
            name: known.certificate_name,
            no: known.version_no,
          }),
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
