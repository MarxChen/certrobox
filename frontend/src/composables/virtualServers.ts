import type {
  Binding,
  BindingScope,
  KnownCertificate,
  ScopeOption,
  ScopeUsage,
} from '@/api/targets'
import {
  profileOf,
  replacedGroup,
  sameScope,
  serverDetail,
  serverName,
  virtualServers,
  type ServerName,
} from '@/composables/targets'

/**
 * FortiADC shown by virtual server (M5 WP-4j). The device replaces the certificate of a
 * certificate group's member, and that is what a binding stores; a person looks for the virtual
 * server the site is on. A group made in `global` serves virtual servers of several VDOMs: the
 * VDOM shown is the virtual server's own, never `global`.
 */

/** The service whose places are shown by virtual server. */
export const BY_VIRTUAL_SERVER = 'cert_group'

/** Where a binding or a push job is, as the lists show it. */
export interface Placed {
  service: string
  scope: BindingScope | null | undefined
  usage?: ScopeUsage | null
}

/** A virtual server as the lists show it (M5 WP-4l); null where the last read does not tell. */
export interface ListedServer extends ServerName {
  /** As `used_by` names it, unique on the device. */
  id: string
  /** Where it listens: `<ip>:<ports>`. */
  address: string | null
  /** Its client SSL profile (M5 WP-4m). */
  profile: string | null
  /** "Client SNI Required" of that profile. */
  clientSni: boolean | null
}

/** root's first, then by VDOM and name; servers without VDOMs by name. */
export function compareServers(a: ServerName, b: ServerName): number {
  const order = (vdom: string | null) => (vdom === null || vdom === 'root' ? '' : vdom)
  return order(a.vdom).localeCompare(order(b.vdom)) || a.name.localeCompare(b.name)
}

/** The virtual servers of a FortiADC binding or job, from the target's last read; empty for
 * other services and when the read does not tell. */
export function serversOf(placed: Placed): ListedServer[] {
  if (placed.service !== BY_VIRTUAL_SERVER) return []
  const { usage } = placed
  return (usage?.used_by ?? []).map((name, index) => ({
    id: name,
    ...serverName(name),
    address: usage?.addresses?.[index] ?? null,
    profile: usage?.profiles?.[index] ?? null,
    clientSni: usage?.client_sni?.[index] ?? null,
  }))
}

/** What is left to say about a certificate group's scope: not `global`, which is no VDOM, and
 * not the number of the only member most groups have. */
export function shownScope(scope: BindingScope | null | undefined): BindingScope {
  return Object.fromEntries(
    Object.entries(scope ?? {}).filter(
      ([key, value]) => !(key === 'vdom' && value === 'global') && !(key === 'member' && value === 1),
    ),
  )
}

/** The VDOMs of `serversOf`, one per server. When the read does not tell, the binding's own;
 * a global group's says nothing about the servers. */
export function vdomsOf(placed: Placed): string[] {
  const servers = serversOf(placed)
  if (servers.length > 0) return servers.flatMap((s) => (s.vdom === null ? [] : [s.vdom]))
  const vdom = shownScope(placed.scope).vdom
  return vdom === undefined ? [] : [String(vdom)]
}

/** One row of the virtual servers on the device: a server with one certificate of its group. */
export interface VirtualServerRow extends ListedServer {
  group: string
  option: ScopeOption
  /** This certificate's place in the group a push can create for the server (M5 WP-4p). */
  create: ScopeOption | null
  /** Its certificate can only be replaced that way: the group in use is a built-in one. */
  needsCreate: boolean
}

/** The virtual servers of a FortiADC read, root's first, then by VDOM and name; one with several
 * certificates (SNI) has a row for each. Groups no virtual server uses are not listed, nor are
 * those an outdated read could not tell (`readIsOutdated`). */
export function virtualServerRows(options: readonly ScopeOption[]): VirtualServerRow[] {
  return virtualServers(options.filter((o) => !isOutdated(o)))
    .flatMap(({ name, members, creates }) =>
      // Only the group to create when the list was cut before the one in use.
      (members.length > 0 ? members : creates).map((option) => {
        const builtIn = option.unsupported === 'built_in'
        // It takes over each certificate under the same number; of a built-in group the only one.
        const create =
          creates.find((c) => builtIn || c.scope.member === option.scope.member) ?? null
        return {
          id: name,
          ...serverName(name),
          address: serverDetail(name, option, 'addresses'),
          clientSni: sniOf(name, option),
          profile: profileOf(name, option),
          // Of a group still to be created: the one in use now.
          group: replacedGroup(option) ?? String(option.scope.group ?? ''),
          option,
          create,
          needsCreate: create?.unsupported === null && (builtIn || option === create),
        }
      }),
    )
    .sort(compareServers)
}

function sniOf(server: string, option: ScopeOption): boolean | null {
  const value = serverDetail(server, option, 'client_sni')
  return value === null ? null : value === 'enable'
}

const isOutdated = (option: ScopeOption) => option.unsupported === 'global_group'

/** A read from before global certificate groups could be bound (M5 WP-4i): it lists them as
 * refused, so the device has to be read again. */
export function readIsOutdated(options: readonly ScopeOption[]): boolean {
  return options.some(isOutdated)
}

/** Where the certificate of a binding is kept on a unit with virtual domains (M5 WP-4p O-7). */
export interface CertificateHome {
  /** The place's own VDOM; null for a group of `global`, whose certificates are always there. */
  vdom: string | null
}

/** The choice there is for a place; null without virtual domains, or for a service that has none.
 * `shared`: the scope field that names VDOMs and the value every VDOM can use
 * (`DeviceKind.shared_places`). */
export function certificateHome(
  scope: BindingScope | null | undefined,
  options: readonly ScopeOption[],
  shared: readonly [string, string] | undefined,
): CertificateHome | null {
  if (!shared || !scope) return null
  const [key, everywhere] = shared
  const vdom = scope[key]
  if (vdom === undefined || vdom === '') return null
  // On a unit without them every place is `root`, and no virtual server's name has a VDOM.
  const divided =
    vdom !== 'root' ||
    options.some(
      (o) =>
        (o.scope[key] ?? 'root') !== 'root' || o.used_by.some((name) => serverName(name).vdom !== null),
    )
  if (!divided) return null
  return { vdom: vdom === everywhere ? null : String(vdom) }
}

/** The binding's certificate is where every VDOM can use it. */
export const keptInGlobal = (binding: Pick<Binding, 'service' | 'scope' | 'shared_store'>) =>
  binding.shared_store === true ||
  (binding.service === BY_VIRTUAL_SERVER && binding.scope.vdom === 'global')

/** The certificate of the library that a place uses now, or null. */
export function knownCertificate(
  option: ScopeOption | null | undefined,
  known: readonly KnownCertificate[] | undefined,
): KnownCertificate | null {
  const name = option?.details.certificate
  return known?.find((c) => c.object_name === name) ?? null
}

/** A field the form fills in by itself after a pick: what the person chose stays, except when the
 * pick leads to a binding that exists (`entered`), whose own values are shown then. */
export function refill<T>(
  current: T | null,
  filledBefore: T | null,
  next: T | null,
  entered: boolean,
): T | null {
  return entered || current === null || current === filledBefore ? next : current
}

/** The binding that already holds a place: two virtual servers of one certificate group have one
 * certificate on the device, so they share one binding. */
export function bindingAt(
  option: ScopeOption | null | undefined,
  bindings: readonly Binding[],
  service: string = BY_VIRTUAL_SERVER,
): Binding | null {
  if (!option) return null
  return bindings.find((b) => b.service === service && sameScope(b.scope, option.scope)) ?? null
}
