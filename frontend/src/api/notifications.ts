import type { ExpiryStatus } from './certificates'
import { api } from './client'
import type { PushJob } from './pushJobs'

/**
 * Notification bell (UI v2 WP-5, V2-Q6 A): push results of the last days that need a look and
 * urgent / expired certificates, in the caller's scope, until the M7 notification centre.
 */

export interface ExpiryNotice {
  certificate_id: string
  name: string
  expiry_status: ExpiryStatus
  days_remaining: number | null
  not_after: string
  /** When the certificate entered its status. */
  since: string
}

/** A job found a new management certificate and pinned it by itself (M5 WP-4t, T-11). */
export interface PinNotice {
  target_id: string
  name: string
  kind: string
  changed_at: string
}

export interface NoticeGroup<T> {
  items: T[]
  total: number
  /** Items newer than the last time the bell was opened. */
  unread: number
}

export interface Notifications {
  push: NoticeGroup<PushJob>
  expiry: NoticeGroup<ExpiryNotice>
  pins: NoticeGroup<PinNotice>
  seen_at: string | null
  limit: number
  push_days: number
}

export const notificationsApi = {
  /** `background`: the bell's own polling, which must not extend the idle logout. */
  get: (background = false) => api<Notifications>('/api/notifications', { background }),
  markSeen: () => api<{ seen_at: string }>('/api/notifications/seen', { method: 'POST' }),
}
