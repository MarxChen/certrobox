import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest'

import type { Notifications } from '@/api/notifications'

import { unreadOf, useNotificationBell } from './notificationBell'

function data(pushUnread: number, expiryUnread: number, pinsUnread = 0): Notifications {
  return {
    push: { items: [], total: pushUnread, unread: pushUnread },
    expiry: { items: [], total: expiryUnread, unread: expiryUnread },
    pins: { items: [], total: pinsUnread, unread: pinsUnread },
    seen_at: null,
    limit: 10,
    push_days: 7,
  }
}

describe('notification bell', () => {
  beforeEach(() => {
    vi.useFakeTimers()
  })
  afterEach(() => {
    vi.useRealTimers()
  })

  it('adds the unread counts of all groups', () => {
    expect(unreadOf(null)).toBe(0)
    expect(unreadOf(data(2, 3))).toBe(5)
    expect(unreadOf(data(2, 3, 1))).toBe(6)
  })

  it('polls in the background until stopped', async () => {
    const get = vi.fn((background?: boolean) => {
      void background
      return Promise.resolve(data(1, 0))
    })
    const bell = useNotificationBell({ get, markSeen: vi.fn() }, 1000)
    bell.start()
    await vi.advanceTimersByTimeAsync(0)
    expect(get).toHaveBeenLastCalledWith(true)
    expect(bell.unread.value).toBe(1)
    await vi.advanceTimersByTimeAsync(2000)
    expect(get).toHaveBeenCalledTimes(3)
    bell.stop()
    await vi.advanceTimersByTimeAsync(5000)
    expect(get).toHaveBeenCalledTimes(3)
  })

  it('opening refreshes (as the person) and marks everything read', async () => {
    const get = vi.fn((background?: boolean) => {
      void background
      return Promise.resolve(data(2, 1, 1))
    })
    const markSeen = vi.fn(() => Promise.resolve({ seen_at: '2026-12-14T01:00:00Z' }))
    const bell = useNotificationBell({ get, markSeen })
    await bell.opened()
    expect(get).toHaveBeenLastCalledWith(false)
    expect(markSeen).toHaveBeenCalledTimes(1)
    expect(bell.unread.value).toBe(0)
    expect(bell.data.value?.seen_at).toBe('2026-12-14T01:00:00Z')
    expect(bell.data.value?.push.total).toBe(2)
  })

  it('keeps the dot when marking fails, and does not mark when loading fails', async () => {
    const markSeen = vi.fn(() => Promise.reject(new Error('down')))
    const bell = useNotificationBell({ get: () => Promise.resolve(data(1, 0)), markSeen })
    await bell.opened()
    expect(bell.unread.value).toBe(1)

    const failing = vi.fn(() => Promise.resolve({ seen_at: 'x' }))
    const broken = useNotificationBell({
      get: () => Promise.reject(new Error('down')),
      markSeen: failing,
    })
    await broken.opened()
    expect(broken.failed.value).toBe(true)
    expect(failing).not.toHaveBeenCalled()
  })
})
