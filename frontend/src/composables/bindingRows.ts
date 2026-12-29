import type { Binding, ServerCheck } from '@/api/targets'

import { serverName } from './targets'
import { BY_VIRTUAL_SERVER, compareServers, serversOf, type ListedServer } from './virtualServers'

/**
 * The binding lists of the target page and the certificate page (M5 WP-4m): FortiADC has one row
 * per virtual server and certificate, each with its own SSL Check; every other service has one row
 * per binding. Rows of one binding share its certificate: pushing, changing or deleting one of
 * them is done to all.
 */

/** A row's SSL Check: its virtual server's, or the binding's own. */
export interface RowCheck extends Omit<ServerCheck, 'server'> {
  /** The server to check; null = the binding's own address. */
  server: string | null
  /** The address actually checked, when none was entered (the management service). */
  check_address: string | null
}

export interface BindingRow<B extends Binding = Binding> {
  key: string
  binding: B
  /** Null: another service, or no virtual server is known. */
  server: ListedServer | null
  check: RowCheck
}

const NEVER_SET: Omit<RowCheck, 'server'> = {
  confirm: null,
  check_address: null,
  check_state: 'not_set',
  check_result: null,
  checked_at: null,
  observed_fingerprint: null,
  observed_at: null,
}

/** The virtual servers of a binding. One whose device was not read since is known by the servers
 * that have an SSL Check address. */
function listedServers(binding: Binding): ListedServer[] {
  if (binding.usage) return serversOf(binding)
  if (binding.service !== BY_VIRTUAL_SERVER) return []
  return (binding.checks ?? []).map(({ server }) => ({
    id: server,
    ...serverName(server),
    address: null,
    profile: null,
    clientSni: null,
  }))
}

function checkOf(binding: Binding, server: ListedServer | null): RowCheck {
  const own = binding.checks?.find((c) => c.server === server?.id)
  if (own) return { ...own, check_address: null }
  // One address for the whole binding (from before WP-4m) is every row's.
  if (server === null || binding.confirm !== null) {
    const { confirm, check_address, check_state, check_result, checked_at } = binding
    const { observed_fingerprint, observed_at } = binding
    return {
      server: null,
      confirm,
      check_address,
      check_state,
      check_result,
      checked_at,
      observed_fingerprint,
      observed_at,
    }
  }
  return { server: server.id, ...NEVER_SET }
}

/** In the order of the bindings; of each target, the virtual servers come last, root's first,
 * then by VDOM and name, so that one with several certificates (SNI) has its rows together. */
export function bindingRows<B extends Binding>(bindings: readonly B[]): BindingRow<B>[] {
  const targets = new Map<string, { plain: BindingRow<B>[]; byServer: BindingRow<B>[] }>()
  for (const binding of bindings) {
    const rows = targets.get(binding.target_id) ?? { plain: [], byServer: [] }
    targets.set(binding.target_id, rows)
    const servers = listedServers(binding)
    if (servers.length === 0) {
      rows.plain.push({ key: binding.id, binding, server: null, check: checkOf(binding, null) })
    }
    for (const server of servers) {
      const key = `${binding.id} ${server.id}`
      rows.byServer.push({ key, binding, server, check: checkOf(binding, server) })
    }
  }
  return [...targets.values()].flatMap(({ plain, byServer }) => [
    ...plain,
    ...byServer.sort((a, b) =>
      a.server !== null && b.server !== null ? compareServers(a.server, b.server) : 0,
    ),
  ])
}
