import type { Binding, BindingScope, ScopeOption } from '@/api/targets'
import type { CertVersion } from '@/api/certificates'

import { commonName } from './inspections'
import { offeredMembers, sameScope, virtualServers } from './targets'
import { BY_VIRTUAL_SERVER } from './virtualServers'

/**
 * FortiADC: a certificate for another domain added to a certificate group beside those it has
 * (M5 WP-4k). The device picks one by the domain the client asks for (SNI), so the group gets
 * another member and every SSL Check address needs a domain of the new certificate.
 */

/** The details that tell where a group is used, or that the push creates it (M5 WP-4p), not which
 * certificate a member has. */
const OF_THE_GROUP = ['profile', 'server_profiles', 'addresses', 'client_sni', 'replaced_group']

/** `details.added`: the member is not on the device; the push adds it. */
export const isAdded = (option: ScopeOption) => option.details.added === 'enable'

const groupOf = (scope: BindingScope): BindingScope =>
  Object.fromEntries(Object.entries(scope).filter(([key]) => key !== 'member'))

/** The members of a group in the read, whichever one `scope` names. */
export function groupMembers(options: readonly ScopeOption[], scope: BindingScope): ScopeOption[] {
  return options.filter((o) => sameScope(groupOf(o.scope), groupOf(scope)))
}

/** The place of a member that is still to be added; null when the read does not have its group. */
export function addedAt(options: readonly ScopeOption[], scope: BindingScope): ScopeOption | null {
  const [beside] = groupMembers(options, scope)
  if (!beside) return null
  const kept = Object.entries(beside.details).filter(([key]) => OF_THE_GROUP.includes(key))
  return {
    scope: { ...beside.scope, ...scope },
    details: { ...Object.fromEntries(kept), added: 'enable' },
    used_by: beside.used_by,
    unsupported: null,
  }
}

/** The member a push can add for a virtual server, with the lowest number that neither the device
 * nor a binding uses; null when its group cannot be changed. With `create`, of the group the push
 * creates for the server; not when that replaces a built-in group, whose certificate is never kept
 * beside another. */
export function memberToAdd(
  options: readonly ScopeOption[],
  server: string | null,
  bindings: readonly Binding[],
  create = false,
): ScopeOption | null {
  const choice = virtualServers(options).find((c) => c.name === server)
  const beside = offeredMembers(choice, create).find((m) => m.unsupported === null)
  if (!beside) return null
  if (create && !choice?.members.some((m) => m.unsupported === null)) return null
  const used = new Set(
    [
      ...groupMembers(options, beside.scope),
      ...bindings.filter(
        (b) =>
          b.service === BY_VIRTUAL_SERVER && sameScope(groupOf(b.scope), groupOf(beside.scope)),
      ),
    ].map(({ scope }) => Number(scope.member)),
  )
  let member = 1
  while (used.has(member)) member++
  return addedAt(options, { ...beside.scope, member })
}

/** The domains a FortiADC picks a certificate by: those of the SAN, then the CN. */
export function certificateDomains(version: CertVersion | null | undefined): string[] {
  if (!version) return []
  const cn = commonName(version.subject_dn)
  const names = version.san.filter((s) => s.type === 'dns').map((s) => s.value)
  return [...new Set(cn === version.subject_dn ? names : [...names, cn])]
}

/** What to fill in before the address: the first domain a client can ask for as it is. */
export function firstDomain(domains: readonly string[]): string | null {
  return domains.find((d) => /^[a-z0-9-]+(\.[a-z0-9-]+)+$/i.test(d) && !isIp(d)) ?? null
}

export const isIp = (host: string) => /^\d{1,3}(\.\d{1,3}){3}$/.test(host) || host.includes(':')

function matches(domain: string, host: string): boolean {
  const [pattern, asked] = [domain, host].map((n) => n.toLowerCase().replace(/\.$/, '')) as [
    string,
    string,
  ]
  return pattern.startsWith('*.')
    ? asked.indexOf('.') > 0 && asked.slice(asked.indexOf('.')) === pattern.slice(1)
    : pattern === asked
}

/** Whether an SSL Check address asks for one of the certificate's domains; an empty one, which is
 * not checked, needs none. The API and the agent check again. */
export function asksForDomain(text: string, domains: readonly string[]): boolean {
  const address = text.trim().replace(/^https:\/\//i, '').split('/')[0] ?? ''
  if (address === '') return true
  const [name = ''] = address.split('@')
  const host = /^\[.*\]/.test(name) ? '' : name.replace(/:\d{1,5}$/, '')
  return !isIp(host) && domains.some((d) => matches(d, host))
}
