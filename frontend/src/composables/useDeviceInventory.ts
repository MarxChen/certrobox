import { ref } from 'vue'

import { targetsApi, type ScopeOption, type TargetInventory } from '@/api/targets'
import { scopeKey, virtualServers } from '@/composables/targets'

/** The binding form reads the device by itself when the last read is older (M5 WP-4f). */
export const STALE_AFTER_MS = 10 * 60 * 1000

/** Whether the last read is too old to pick a place from. A time ahead of this computer's clock
 * by as much counts as old too: one of the clocks is wrong. */
export function readIsStale(readAt: string | null | undefined, now = Date.now()): boolean {
  if (!readAt) return true
  // An unreadable time compares false, so it is old.
  return !(Math.abs(now - Date.parse(readAt)) <= STALE_AFTER_MS)
}

/** Whether what was picked (a scope's key, and FortiADC's virtual server) is not in the list
 * read since. */
export function placeIsGone(
  options: readonly ScopeOption[],
  picked: string | null,
  server: string | null,
): boolean {
  return (
    (picked !== null && !options.some((o) => scopeKey(o.scope) === picked)) ||
    (server !== null && !virtualServers(options).some((s) => s.name === server))
  )
}

const readTime = (found: TargetInventory | null): number =>
  found?.read_at ? Date.parse(found.read_at) : 0

/** What a target's device offers: the last read, and a new read of the device. `describe` puts
 * a failed read into words. */
export function useDeviceInventory(describe: (e: unknown) => string) {
  const inventory = ref<TargetInventory | null>(null)
  const reading = ref(false)
  const readError = ref<string | null>(null)
  let current: string | null = null

  /** The last read, from the console. Without one, manual entry still works. */
  async function load(targetId: string): Promise<void> {
    current = targetId
    inventory.value = null
    readError.value = null
    let found: TargetInventory
    try {
      found = await targetsApi.inventory(targetId)
    } catch {
      return
    }
    // A read of the device that ended in the meantime is newer.
    if (current === targetId && readTime(inventory.value) <= readTime(found)) {
      inventory.value = found
    }
  }

  /** Read the device now; whether there is a new list. A failure keeps the last one. */
  async function read(targetId: string): Promise<boolean> {
    if (reading.value) return false
    reading.value = true
    readError.value = null
    try {
      const found = await targetsApi.readInventory(targetId)
      if (current !== targetId) return false
      inventory.value = found
      return true
    } catch (e) {
      if (current === targetId) readError.value = describe(e)
      return false
    } finally {
      reading.value = false
    }
  }

  return { inventory, reading, readError, load, read }
}
