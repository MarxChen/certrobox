import { beforeEach, describe, expect, it, vi } from 'vitest'

import type { ScopeOption, TargetInventory } from '@/api/targets'
import { scopeKey } from '@/composables/targets'

const api = vi.hoisted(() => ({ inventory: vi.fn(), readInventory: vi.fn() }))
vi.mock('@/api/targets', () => ({ targetsApi: api }))

import { placeIsGone, readIsStale, useDeviceInventory } from './useDeviceInventory'

const NOW = Date.parse('2026-12-26T08:00:00Z')
const at = (time: string) =>
  ({ supported: true, read_at: `2026-12-26T${time}Z`, inventory: null }) as TargetInventory
const option = (group: string, usedBy: string[]) =>
  ({
    scope: { group, member: 1 },
    used_by: usedBy,
    details: {},
    unsupported: null,
  }) as unknown as ScopeOption

function deferred<T>() {
  let resolve!: (value: T) => void
  let reject!: (reason: unknown) => void
  const promise = new Promise<T>((ok, fail) => {
    resolve = ok
    reject = fail
  })
  return { promise, resolve, reject }
}

beforeEach(() => {
  api.inventory.mockReset()
  api.readInventory.mockReset()
})

describe('readIsStale', () => {
  it('keeps a read of the last ten minutes', () => {
    expect(readIsStale('2026-12-26T07:50:00Z', NOW)).toBe(false)
    expect(readIsStale('2026-12-26T07:49:59Z', NOW)).toBe(true)
  })

  it('is old when never read, unreadable, or far ahead of the clock', () => {
    expect(readIsStale(null, NOW)).toBe(true)
    expect(readIsStale('soon', NOW)).toBe(true)
    expect(readIsStale('2026-12-26T08:00:05Z', NOW)).toBe(false)
    expect(readIsStale('2026-12-26T09:00:00Z', NOW)).toBe(true)
  })
})

describe('placeIsGone', () => {
  const options = [option('a', ['vs-1']), option('b', [])]

  it('finds the picked place and server in the new list', () => {
    expect(placeIsGone(options, null, null)).toBe(false)
    expect(placeIsGone(options, scopeKey({ group: 'a', member: 1 }), 'vs-1')).toBe(false)
  })

  it('tells when the place or the server is not there any more', () => {
    expect(placeIsGone(options, scopeKey({ group: 'c', member: 1 }), null)).toBe(true)
    expect(placeIsGone(options, null, 'vs-2')).toBe(true)
  })
})

describe('useDeviceInventory', () => {
  const failed = (e: unknown) => `failed: ${String(e)}`

  it('shows the last read, then the new one', async () => {
    api.inventory.mockResolvedValue(at('04:28:40'))
    const answer = deferred<TargetInventory>()
    api.readInventory.mockReturnValue(answer.promise)
    const { inventory, reading, load, read } = useDeviceInventory(failed)

    await load('t1')
    expect(inventory.value?.read_at).toBe('2026-12-26T04:28:40Z')
    const done = read('t1')
    expect(reading.value).toBe(true)
    expect(inventory.value?.read_at).toBe('2026-12-26T04:28:40Z')

    answer.resolve(at('07:44:00'))
    expect(await done).toBe(true)
    expect(reading.value).toBe(false)
    expect(inventory.value?.read_at).toBe('2026-12-26T07:44:00Z')
  })

  it('keeps the last read when the device cannot be read', async () => {
    api.inventory.mockResolvedValue(at('04:28:40'))
    api.readInventory.mockRejectedValue('device_unreachable')
    const { inventory, reading, readError, load, read } = useDeviceInventory(failed)

    await load('t1')
    expect(await read('t1')).toBe(false)
    expect(readError.value).toBe('failed: device_unreachable')
    expect(reading.value).toBe(false)
    expect(inventory.value?.read_at).toBe('2026-12-26T04:28:40Z')
  })

  it('reads the device once at a time', async () => {
    api.inventory.mockResolvedValue(at('04:28:40'))
    const answer = deferred<TargetInventory>()
    api.readInventory.mockReturnValue(answer.promise)
    const { load, read } = useDeviceInventory(failed)

    await load('t1')
    const first = read('t1')
    expect(await read('t1')).toBe(false)
    answer.resolve(at('07:44:00'))
    expect(await first).toBe(true)
    expect(api.readInventory).toHaveBeenCalledTimes(1)
  })

  it('does not put the last read over a newer one', async () => {
    const stored = deferred<TargetInventory>()
    api.inventory.mockReturnValue(stored.promise)
    api.readInventory.mockResolvedValue(at('07:44:00'))
    const { inventory, load, read } = useDeviceInventory(failed)

    const loading = load('t1')
    await read('t1')
    stored.resolve(at('04:28:40'))
    await loading
    expect(inventory.value?.read_at).toBe('2026-12-26T07:44:00Z')
  })

  it('drops the answer for a target the form has left', async () => {
    api.inventory.mockResolvedValue(at('04:28:40'))
    const answer = deferred<TargetInventory>()
    api.readInventory.mockReturnValue(answer.promise)
    const { inventory, load, read } = useDeviceInventory(failed)

    await load('t1')
    const done = read('t1')
    await load('t2')
    answer.resolve(at('07:44:00'))
    expect(await done).toBe(false)
    expect(inventory.value?.read_at).toBe('2026-12-26T04:28:40Z')
  })
})
