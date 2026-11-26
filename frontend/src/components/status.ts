/**
 * Status levels shared by StatusBadge and KpiTile (docs/ui/components/StatusBadge.md).
 *
 * Five severities (valid → critical) plus running and unknown. Red (critical) is reserved
 * for things a person must handle now.
 */

export const STATUS_LEVELS = [
  'valid',
  'soon',
  'urgent',
  'expired',
  'critical',
  'running',
  'unknown',
] as const

export type StatusLevel = (typeof STATUS_LEVELS)[number]

/** Value tones a KPI tile may use (no background, color only). */
export type KpiTone = 'soon' | 'urgent' | 'expired' | 'critical'
