import type { Binding, ScopeOption, ServerConfirm } from '@/api/targets'

import { firstAddress, listensOn, refilled, segmentsOf } from './sslCheckAddress'

/**
 * The binding form's SSL Check addresses of the virtual servers that share a certificate (M5
 * WP-4m, S-2): one field each, filled in with where the device says it listens; the domain is the
 * person's to add. An emptied one is stored as "not checked".
 */

/** Virtual server (as `used_by` names it) -> where it listens (`<ip>:<ports>`), null when the read
 * does not tell. */
export type Listening = Map<string, string | null>

export interface ServerAddress {
  server: string
  text: string
  /** What the form filled in by itself; anything else in the field is the person's own. */
  filled: string | null
  listens: string | null
}

/** The virtual servers of a place in the last read. */
export function listeningAt(option: ScopeOption): Listening {
  const segments = segmentsOf(option.details.addresses)
  return new Map(option.used_by.map((name, i) => [name, segments[i] ?? null]))
}

/** One virtual server alone: it listens there whichever certificate of its group is picked, or
 * when none of them can be replaced (M5 WP-4i). */
export function listeningAlone(options: readonly ScopeOption[], server: string): Listening {
  const known = options.map((o) => listeningAt(o).get(server))
  return new Map([[server, known.find((segment) => segment != null) ?? null]])
}

/** The virtual servers of a binding whose place is not in the read the form has. */
export function listeningOf({ usage, checks }: Binding): Listening {
  return usage
    ? new Map(usage.used_by.map((name, i) => [name, usage.addresses?.[i] ?? null]))
    : new Map((checks ?? []).map(({ server }) => [server, null]))
}

/** The fields for the servers of a place; `binding` is the one it has, `current` the fields so
 * far, whose typed addresses stay. `domain` (M5 WP-4k) is written before the address of a
 * certificate that the device picks by it. */
export function serverAddresses(
  servers: Listening,
  binding: Binding | null,
  current: readonly ServerAddress[],
  domain: string | null = null,
): ServerAddress[] {
  const stored = new Map((binding?.checks ?? []).map((c) => [c.server, c.confirm]))
  // One address for the whole binding, from before each server had its own.
  const shared = binding?.confirm ?? null
  const takesShared = (listens: string | null) =>
    shared !== null &&
    (servers.size === 1 || (listens !== null && listensOn(listens, shared) === true))
  const suggested = (listens: string | null) => {
    const address = firstAddress(listens)
    return address !== null && domain !== null ? `${domain}@${address}` : address
  }
  return [...servers].map(([server, listens]) => {
    const own = stored.get(server)
    const next = own !== undefined ? own : takesShared(listens) ? shared : suggested(listens)
    const before = current.find((a) => a.server === server)
    if (before === undefined) return { server, listens, text: next ?? '', filled: next }
    // A new read with the same address: one the person emptied stays empty.
    const text =
      before.filled === next ? before.text : refilled(before.text, before.filled, next)
    return { server, listens, text, filled: next }
  })
}

/** The address of the virtual server the form is about, and those of the others that share its
 * certificate (M5 WP-4m2); all of them are its own while none is picked or known. */
export function splitAddresses(
  addresses: readonly ServerAddress[],
  main: string | null,
): { own: ServerAddress[]; others: ServerAddress[] } {
  const own = addresses.filter((a) => a.server === main)
  return own.length > 0
    ? { own, others: addresses.filter((a) => a.server !== main) }
    : { own: [...addresses], others: [] }
}

/** The binding's one address when none of the fields took it over. */
export function addressLeftOut(
  binding: Binding | null,
  addresses: readonly ServerAddress[],
): string | null {
  const shared = binding?.confirm ?? null
  return addresses.length === 0 || addresses.some((a) => a.filled === shared) ? null : shared
}

/** Where the device says the server listens, when the address typed for it is another; null when
 * it is right, or when that cannot be told. */
export function otherAddress({
  listens,
  text,
}: Pick<ServerAddress, 'listens' | 'text'>): string | null {
  return listens !== null && listensOn(listens, text) === false ? listens : null
}

/** What to send. */
export function serverConfirms(addresses: readonly ServerAddress[]): ServerConfirm[] {
  return addresses.map(({ server, text }) => ({ server, confirm: text.trim() || null }))
}

/** Whether saving would change what the binding has: an unchanged list is not sent, because the
 * API compares its servers with the last read. */
export function confirmsChanged(binding: Binding, confirms: readonly ServerConfirm[]): boolean {
  const stored = new Map((binding.checks ?? []).map((c) => [c.server, c.confirm]))
  return (
    binding.confirm != null ||
    stored.size !== confirms.length ||
    confirms.some((c) => stored.get(c.server) !== c.confirm)
  )
}
