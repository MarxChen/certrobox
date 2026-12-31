import { useI18n } from 'vue-i18n'

import type { KnownCertificate, ScopeOption } from '@/api/targets'

import type { BindingRow } from './bindingRows'
import { SERVER_SSL, directPlace, dnsPorts, isDirect } from './directServices'
import { outcomeKey } from './pushJobs'
import { serverText } from './targets'
import {
  BY_VIRTUAL_SERVER,
  knownCertificate,
  serversOf,
  shownScope,
  type Placed,
} from './virtualServers'

export type ScopeValues = Record<string, string | number | boolean>

/** At most this many virtual servers are named in the binding form (M5 WP-4u). */
export const SERVERS_NAMED = 5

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
    if (serversOf(item).length === 0) return scope(shownScope(item.scope))
    const names = (item.usage?.used_by ?? []).map(serverText).join(i18n.t('common.listSeparator'))
    return withMember(names, item.scope, item.usage?.is_default)
  }
  /** Which certificate of the group: its member, and whether it is the default of several (M5
   * WP-4k). */
  function withMember(
    names: string,
    values: ScopeValues | null | undefined,
    isDefault = false,
  ): string {
    const { member } = shownScope(values)
    return [
      names,
      ...(member === undefined ? [] : [i18n.t('bindings.virtualServer.member', { member })]),
      ...(isDefault ? [i18n.t('bindings.virtualServer.default')] : []),
    ].join(' · ')
  }
  const certificateText = (known: KnownCertificate) =>
    known.version_no === null
      ? known.certificate_name
      : i18n.t('bindings.inventory.knownVersion', {
          name: known.certificate_name,
          no: known.version_no,
        })
  const placed = (item: Placed) => {
    const text = placeText(item)
    return text ? scoped(item.service, text) : service(item.service)
  }
  function placeText(item: Placed): string {
    if (isDirect(item.service)) return directPlace(item)
    return item.service === BY_VIRTUAL_SERVER ? place(item) : scope(item.scope)
  }
  const sslProfileLines = (name: string | null): string[] =>
    name === null
      ? [i18n.t('common.none')]
      : [i18n.t('bindings.virtualServer.clientProfile'), name]

  return {
    kind: (kind: string) => lookup(`targets.kinds.${kind}`, kind),
    service,
    scope,
    place,
    /** A binding's place as its service has it; empty when there is nothing to tell. */
    placeText,
    /** One virtual server, and which member of its certificate group when not the first (SNI). */
    server: (id: string, values: ScopeValues | null | undefined) =>
      withMember(serverText(id), values),
    /** "service (text)". */
    scoped,
    /** Where a binding or a job is: the service with its scope, e.g. "SSL VPN (VDOM: root)", or
     * just the service. FortiADC (M5 WP-4j, WP-4l): the virtual servers when the last read tells
     * them, "Virtual Server (www-vs (root))"; else the certificate group. */
    placed,
    /** One row of a binding list (M5 WP-4m): its own virtual server, "Virtual Server (www-vs
     * (vd1))", or the binding as `placed` has it. */
    row: ({ binding, server }: Pick<BindingRow, 'binding' | 'server'>) =>
      server === null
        ? placed(binding)
        : scoped(
            binding.service,
            withMember(serverText(server.id), binding.scope, binding.usage?.is_default),
          ),
    /** The virtual servers that share one certificate on the device, when there are several: what
     * is done to one is done to all (M5 WP-4m). */
    sharing(item: Placed): string | null {
      const names = serversOf(item).map((s) => serverText(s.id))
      return names.length > 1 ? names.join(i18n.t('common.listSeparator')) : null
    },
    /** Virtual servers inside a sentence; of a long list the first ones and how many there are
     * (M5 WP-4u). */
    servers(ids: readonly string[]): string {
      const names = ids.slice(0, SERVERS_NAMED).map(serverText).join(i18n.t('common.listSeparator'))
      return ids.length <= SERVERS_NAMED
        ? names
        : i18n.t('bindings.virtualServer.andMore', { names, count: ids.length })
    },
    /** The lines of a narrow list's service cell (M5 WP-4q): the service, then the row's virtual
     * server with its VDOM; one line for the services without virtual servers, except those whose
     * profile and VDOM get their own (M5 WP-4n). */
    rowLines: ({ binding, server }: Pick<BindingRow, 'binding' | 'server'>): string[] => {
      if (server !== null) {
        return [
          service(binding.service),
          withMember(serverText(server.id), binding.scope, binding.usage?.is_default),
        ]
      }
      if (!isDirect(binding.service)) return [placed(binding)]
      const where = directPlace(binding)
      return where ? [service(binding.service), where] : [service(binding.service)]
    },
    /** The lines of an SSL profile cell (M5 WP-4q): the kind of profile, told from the profiles
     * for the servers behind (M5 WP-4n), then its name. */
    sslProfileLines,
    /** The same for a row of a binding list. */
    rowProfile: ({ binding, server }: Pick<BindingRow, 'binding' | 'server'>): string[] =>
      binding.service === SERVER_SSL
        ? [i18n.t('bindings.virtualServer.serverProfile'), String(binding.scope.profile ?? '')]
        : sslProfileLines(server?.profile ?? null),
    /** FortiADC's "Client SNI Required" (M5 WP-4l). */
    clientSni: (required: boolean | null) =>
      required === null
        ? i18n.t('common.none')
        : i18n.t(`bindings.virtualServer.clientSni.${required ? 'enabled' : 'disabled'}`),
    /** FortiADC's DNS setting: which of the two services are on, and their ports (M5 WP-4n). */
    dnsPortLines(option: ScopeOption): string[] {
      const { dot, dohs } = dnsPorts(option)
      return [
        { name: 'DNS over TLS', port: dot },
        { name: 'DNS over HTTPS', port: dohs },
      ].map((one) => i18n.t(`bindings.direct.${one.port === null ? 'portOff' : 'portOn'}`, one))
    },
    /** A certificate on the device as the library knows it: "www.example.com (version 3)". */
    knownCertificate: certificateText,
    /** A member of a certificate group: its certificate, under the library's name when it is
     * there, its number and whether it is the default one. */
    groupMember(option: ScopeOption, certificates: readonly KnownCertificate[]): string {
      const known = knownCertificate(option, certificates)
      return [
        known ? certificateText(known) : (option.details.certificate ?? i18n.t('common.none')),
        i18n.t('bindings.virtualServer.member', { member: option.scope.member }),
        ...(option.details.default ? [i18n.t('bindings.virtualServer.default')] : []),
      ].join(' · ')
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
    /** The same for a step of a push that went on whatever the SSL Check said: a forced one (M5
     * WP-4t), or one for a certificate several virtual servers share (WP-4u). */
    stepCode(code: string, wentOn: boolean): string {
      return wentOn ? lookup(`push.forcedCodes.${code}`, this.code(code)) : this.code(code)
    },
    /** What a step is about. For an SSL Check address that is not the service's (M5 WP-4m2):
     * "[<server> · ]<entered> ≠ <on the device>". */
    stepDetail(step: { code?: string | null; detail?: string | null }): string {
      const detail = step.detail ?? ''
      const [entered, onDevice, ...rest] = detail.split(' ≠ ')
      if (step.code !== 'confirm_wrong_address' || !entered || !onDevice || rest.length > 0) {
        return detail
      }
      const at = entered.lastIndexOf(' · ')
      const text = i18n.t('push.detail.wrongAddress', {
        entered: at < 0 ? entered : entered.slice(at + 3),
        listed: onDevice,
      })
      return at < 0 ? text : `${serverText(entered.slice(0, at))} · ${text}`
    },
    warning: (code: string) => lookup(`push.warnings.${code}`, code),
  }
}
