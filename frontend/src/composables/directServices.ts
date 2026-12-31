import type { Certificate } from '@/api/certificates'
import type { DeviceKind, InventoryRecord, ScopeOption, Target } from '@/api/targets'

import { isIp } from './addedMember'
import { inventoryOptions, serverName, serverText, type PlaceStep } from './targets'
import type { Placed } from './virtualServers'

/**
 * FortiADC settings that name one certificate themselves, without a certificate group (M5 WP-4n):
 * a real server SSL profile, whose certificate the device shows to the servers behind it, and the
 * certificate that DNS over TLS and DNS over HTTPS share.
 */

export const SERVER_SSL = 'server_ssl'
export const DNS_TLS = 'dns_tls'

export const isDirect = (service: string | null | undefined): boolean =>
  service === SERVER_SSL || service === DNS_TLS

/** The binding's place: its real server SSL profile and its VDOM; '' for the DNS setting of a
 * unit without virtual domains. There every place is in `root`, which is therefore named only when
 * the last read shows that the unit has VDOMs. */
export function directPlace({ scope, usage }: Placed): string {
  const profile = scope?.profile === undefined ? '' : String(scope.profile)
  const vdom = String(scope?.vdom ?? 'root')
  const divided = vdom !== 'root' || (usage?.used_by ?? []).some((n) => serverName(n).vdom !== null)
  if (!divided) return profile
  return profile ? `${profile} (${vdom})` : vdom
}

/** The pick list of a unit's places: the VDOM is named as soon as one is not `root`. */
export function optionPlace(option: ScopeOption, options: readonly ScopeOption[]): string {
  const divided = options.some((o) => (o.scope.vdom ?? 'root') !== 'root')
  const profile = option.scope.profile === undefined ? '' : String(option.scope.profile)
  if (!divided) return profile
  return profile ? `${profile} (${option.scope.vdom})` : String(option.scope.vdom)
}

/** The virtual servers that reach a place through their real server pool. */
export const usersOf = (option: ScopeOption): string[] => option.used_by.map(serverText)

/** From the virtual servers to the certificate of a real server SSL profile, for the form's tree. */
export function profileSteps(option: ScopeOption, separator: string): PlaceStep[] {
  const step = (kind: PlaceStep['kind'], name: string | undefined): PlaceStep => ({
    kind,
    name: name || null,
    note: null,
  })
  return [
    step('server', usersOf(option).join(separator)),
    step('pool', option.details.pools),
    step('serverProfile', String(option.scope.profile ?? '')),
    step('certificate', option.details.certificate),
  ]
}

/** The ports DNS over TLS and DNS over HTTPS answer on; null = switched off. */
export const dnsPorts = (option: ScopeOption) => ({
  dot: option.details.dot ?? null,
  dohs: option.details.dohs ?? null,
})

/** With both switched off the device keeps no certificate, so a push stops there. */
export function dnsIsOff(option: ScopeOption): boolean {
  const { dot, dohs } = dnsPorts(option)
  return dot === null && dohs === null
}

/** The SSL Check address to start from for the DNS setting (M5 WP-4n3): the certificate's domain,
 * the target's own IP and the port of DNS over TLS, or of DNS over HTTPS when only that is on. The
 * read does not tell which interface answers DNS. Null when the target's IP cannot be it or is not
 * known: another VDOM has interfaces of its own, and on the management port the GUI answers. */
export function dnsCheckAddress(
  target: Pick<Target, 'host' | 'ip' | 'port'>,
  vdom: string,
  option: ScopeOption | null,
  domain: string | null,
): string | null {
  const ip = target.ip ?? (isIp(target.host) ? target.host : null)
  const { dot, dohs } = option ? dnsPorts(option) : { dot: null, dohs: null }
  const port = dot ?? dohs ?? '853'
  if (ip === null || vdom !== 'root' || port === String(target.port)) return null
  return `${domain === null ? '' : `${domain}@`}${ip.includes(':') ? `[${ip}]` : ip}:${port}`
}

/** One row of the device list below the virtual servers: the setting and the service it is for. */
export interface DirectRow {
  service: typeof SERVER_SSL | typeof DNS_TLS
  option: ScopeOption
}

/** The settings of a unit that name one certificate themselves, the DNS setting first. */
export const directRows = (inventory: InventoryRecord | null | undefined): DirectRow[] =>
  ([DNS_TLS, SERVER_SSL] as const).flatMap((service) =>
    inventoryOptions(inventory, service).map((option) => ({ service, option })),
  )

/** Only the servers behind the device see this service's certificate, so it has no SSL Check. */
export const isUnseen = (
  kind: Pick<DeviceKind, 'unseen'> | null | undefined,
  service: string | null,
): boolean => service !== null && (kind?.unseen ?? []).includes(service)

/** Why DNS over TLS and DNS over HTTPS cannot work with a certificate (M5 WP-4n3), as text keys
 * under `bindings.direct`; what is not known stops nothing. */
export function certificateProblems(
  service: string | null,
  certificate: Pick<Certificate, 'current_version'> | null | undefined,
  now: number = Date.now(),
): ('notForServers' | 'expired')[] {
  const version = certificate?.current_version
  if (service !== DNS_TLS || !version) return []
  return [
    ...(version.server_auth === false ? (['notForServers'] as const) : []),
    ...(Date.parse(version.not_after) < now ? (['expired'] as const) : []),
  ]
}

/** What to know about a certificate before it goes to such a setting (N-11, N-13), as text keys
 * under `bindings.direct`. */
export function certificateNotes(
  service: string | null,
  certificate: Pick<Certificate, 'current_version'> | null | undefined,
): ('notForClients' | 'chainBehind' | 'chainNotSent')[] {
  const version = certificate?.current_version
  if (!isDirect(service) || !version) return []
  const chain = version.chain_length > 0
  if (service === DNS_TLS) return chain ? ['chainNotSent'] : []
  return [
    ...(version.client_auth === false ? (['notForClients'] as const) : []),
    ...(chain ? (['chainBehind'] as const) : []),
  ]
}
