/**
 * Notification bell (UI v2 WP-5, V2-Q6 A, DS NotificationBell): loads GET /api/notifications
 * once and then every POLL_MS as a background request (it does not extend the idle logout);
 * opening the bell marks everything up to now as read (POST /api/notifications/seen).
 */
import { computed, ref, type ComputedRef, type Ref } from 'vue'

import type { Notifications } from '@/api/notifications'

export const NOTIFICATIONS_POLL_MS = 2 * 60 * 1000

export interface NotificationsApi {
  get: (background?: boolean) => Promise<Notifications>
  markSeen: () => Promise<{ seen_at: string }>
}

export interface NotificationBell {
  data: Ref<Notifications | null>
  failed: Ref<boolean>
  unread: ComputedRef<number>
  load: (background?: boolean) => Promise<void>
  /** The bell was opened: refresh, then mark read. */
  opened: () => Promise<void>
  start: () => void
  stop: () => void
}

export function unreadOf(data: Notifications | null): number {
  return data ? data.push.unread + data.expiry.unread + data.pins.unread : 0
}

export function useNotificationBell(
  api: NotificationsApi,
  pollMs = NOTIFICATIONS_POLL_MS,
): NotificationBell {
  const data = ref<Notifications | null>(null)
  const failed = ref(false)
  const unread = computed(() => unreadOf(data.value))
  let timer: ReturnType<typeof setInterval> | null = null

  async function load(background = false): Promise<void> {
    try {
      data.value = await api.get(background)
      failed.value = false
    } catch {
      failed.value = true
    }
  }

  async function opened(): Promise<void> {
    await load()
    if (failed.value || data.value === null) return
    try {
      const { seen_at } = await api.markSeen()
      data.value = {
        ...data.value,
        seen_at,
        push: { ...data.value.push, unread: 0 },
        expiry: { ...data.value.expiry, unread: 0 },
        pins: { ...data.value.pins, unread: 0 },
      }
    } catch {
      // The dot stays; the next poll tries again.
    }
  }

  function start(): void {
    stop()
    void load(true)
    timer = setInterval(() => void load(true), pollMs)
  }

  function stop(): void {
    if (timer !== null) clearInterval(timer)
    timer = null
  }

  return { data, failed, unread, load, opened, start, stop }
}
