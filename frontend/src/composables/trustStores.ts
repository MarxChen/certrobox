/**
 * Display logic of the trust store pages (M3 WP-1), kept out of the views so it can be tested
 * without mounting them.
 */
import type { TrustRoot, TrustStorePlatform } from '@/api/trustStores'
import type { StatusLevel } from '@/components/status'

export interface UpdateState {
  /** StatusBadge level. */
  level: StatusLevel
  /** i18n key under `trustStores.state`. */
  key: 'pending' | 'never' | 'created' | 'unchanged' | 'failed'
}

/** The latest update of a platform, as one badge. */
export function updateState(platform: TrustStorePlatform): UpdateState {
  if (platform.refresh_pending) return { level: 'running', key: 'pending' }
  switch (platform.last_result) {
    case 'created':
      return { level: 'valid', key: 'created' }
    case 'unchanged':
      return { level: 'valid', key: 'unchanged' }
    case 'failed':
      // A failed update keeps the previous version in use: a warning, not an outage, unless
      // the platform has no version at all.
      return { level: platform.active ? 'soon' : 'critical', key: 'failed' }
    default:
      return { level: platform.active ? 'valid' : 'unknown', key: 'never' }
  }
}

/** Attribute columns not worth repeating in the summary (every included root has them). */
const STATUS_COLUMNS = new Set([
  'Mozilla Status',
  'Google Chrome Status',
  'Apple Status',
  'Microsoft Status',
  'CA Owner',
])

/** The published constraints of a root ("Distrust for TLS After Date: 2026.04.15"), if any. */
export function constraintSummary(root: TrustRoot): string[] {
  return Object.entries(root.attrs)
    .filter(([key]) => !STATUS_COLUMNS.has(key))
    .map(([key, value]) => `${key}: ${value}`)
}

/** Whole MiB, for limits shown to the user. */
export function mebibytes(bytes: number): number {
  return Math.floor(bytes / (1024 * 1024))
}

/** Poll while an update is pending (the worker records the result itself). */
export function anyPending(platforms: readonly TrustStorePlatform[]): boolean {
  return platforms.some((p) => p.refresh_pending)
}
