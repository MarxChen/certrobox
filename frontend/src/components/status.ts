/**
 * Status levels shared by StatusBadge and KpiTile (docs/ui/components/StatusBadge.md).
 *
 * Five severities (valid → critical) plus running and unknown. Red (critical) is reserved
 * for things a person must handle now.
 */
import {
  AlertCircle,
  AlertTriangle,
  CalendarOff,
  CircleCheck,
  Clock,
  Help,
  Refresh,
} from '@vicons/tabler'
import type { Component } from 'vue'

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

/** The icon of each level (DS v2 StatusBadge.md), so color is never the only cue. */
export const STATUS_ICONS: Record<StatusLevel, Component> = {
  valid: CircleCheck,
  soon: Clock,
  urgent: AlertTriangle,
  expired: CalendarOff,
  critical: AlertCircle,
  running: Refresh,
  unknown: Help,
}

/** Value tones a KPI tile may use (no background, color only). */
export type KpiTone = 'soon' | 'urgent' | 'expired' | 'critical'
