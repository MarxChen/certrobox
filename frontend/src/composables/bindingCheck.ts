import type { Binding, CheckState, DeviceKind, Target } from '@/api/targets'
import type { StatusLevel } from '@/components/status'

/**
 * A binding's SSL Check (M4 WP-4c): its state's color, whether it can be checked now, and the
 * address shown. Empty on the management service = the target's own address; any other service
 * left empty is not checked ("not set", decided 2026-12-09 11:02).
 */

export const CHECK_LEVEL: Record<CheckState, StatusLevel> = {
  match: 'valid',
  older: 'soon',
  mismatch: 'critical',
  unreachable: 'urgent',
  not_checked: 'unknown',
  not_set: 'unknown',
}

/** "SSL Check now" needs an address; a push in progress checks it itself (the API says so). */
export function canCheck(binding: Pick<Binding, 'check_state'>): boolean {
  return binding.check_state !== 'not_set'
}

/** Whether an empty SSL Check address falls back to the target's address for this service. */
export function usesTargetAddress(kind: DeviceKind | undefined, service: string | null): boolean {
  return Boolean(kind?.management_service && service && kind.management_service === service)
}

/** The target's own address in the SSL Check format (matches the backend's target_address):
 * `host:port`, or `host@ip:port` when a host name has a registered IP; IPv6 in brackets. */
export function targetCheckAddress(target: Pick<Target, 'host' | 'ip' | 'port'>): string {
  const bracket = (address: string) => (address.includes(':') ? `[${address}]` : address)
  return target.ip
    ? `${target.host}@${bracket(target.ip)}:${target.port}`
    : `${bracket(target.host)}:${target.port}`
}

/** What to store for the address field (M5 WP-4h): null when empty, and when it is still
 * `own`, the target's address filled in for the management service, so that the check follows
 * the target when its address changes. */
export function storedAddress(text: string, own: string | null): string | null {
  const typed = text.trim()
  return typed === '' || typed === own ? null : typed
}

/** Replace one binding in a list by id (after "SSL Check now"), keeping the order. */
export function replaceBinding(list: readonly Binding[], updated: Binding): Binding[] {
  return list.map((b) => (b.id === updated.id ? updated : b))
}
