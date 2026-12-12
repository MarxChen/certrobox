/**
 * Idle logout warning (approved 2026-12-10, IT-Q06).
 *
 * The server ends a session after the account's idle limit (`/api/me`
 * `session_idle_minutes`); this only warns before that happens and offers to continue. It
 * never decides on its own that the session is over: when the time is up it asks the server.
 *
 * Timing mirrors the server: `last_seen_at` is written at most every
 * `min(60 s, limit / 10)`, so the server's clock may start up to that much before the last
 * request this tab saw. The deadline is moved earlier by that amount.
 */

export const IDLE_CHANNEL = 'crx-session-activity'

export type IdlePhase = 'active' | 'warning' | 'expired'

export interface IdleTimes {
  /** Show the warning from here (ms since epoch). */
  warnAt: number
  /** The session may be over from here (ms since epoch). */
  expireAt: number
}

/** Like the server's last_seen_at write interval: min(60 s, limit / 10). */
export function writeResolutionMs(idleMinutes: number): number {
  return Math.min(60_000, (idleMinutes * 60_000) / 10)
}

/** How long before the deadline the warning shows: 60 s, or half the limit when shorter. */
export function warningLeadMs(idleMinutes: number): number {
  return Math.min(60_000, (idleMinutes * 60_000) / 2)
}

export function idleTimes(lastActivity: number, idleMinutes: number): IdleTimes {
  const expireAt = lastActivity + idleMinutes * 60_000 - writeResolutionMs(idleMinutes)
  return { warnAt: expireAt - warningLeadMs(idleMinutes), expireAt }
}

export function idlePhase(now: number, lastActivity: number, idleMinutes: number): IdlePhase {
  const { warnAt, expireAt } = idleTimes(lastActivity, idleMinutes)
  if (now >= expireAt) return 'expired'
  return now >= warnAt ? 'warning' : 'active'
}

/** Whole seconds left before the deadline (for the warning text), never below 0. */
export function secondsLeft(now: number, lastActivity: number, idleMinutes: number): number {
  return Math.max(0, Math.ceil((idleTimes(lastActivity, idleMinutes).expireAt - now) / 1000))
}

export interface ActivityMessage {
  type: 'activity'
  at: number
}

/** Messages between tabs of the same browser; anything else on the channel is ignored. */
export function isActivityMessage(data: unknown): data is ActivityMessage {
  if (!data || typeof data !== 'object') return false
  const message = data as Record<string, unknown>
  return message.type === 'activity' && typeof message.at === 'number' && Number.isFinite(message.at)
}
