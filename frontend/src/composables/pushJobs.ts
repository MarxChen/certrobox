/**
 * Push results on screen (M4 WP-4b): the DS v1.3 status level of each outcome (M4-Q06), when a
 * job page keeps refreshing (W4-g), and the impact tree of a certificate (M4-Q07).
 */

import type { Binding } from '@/api/targets'
import type { Outcome, PushJob } from '@/api/pushJobs'
import type { StatusLevel } from '@/components/status'

/**
 * M4-Q06 (D-1, DS v1.3 StatusBadge): rolled back is level 4 (pink, `expired`); failures that
 * need a person are level 5 (red, `critical`); not confirmed is level 3 (orange, `urgent`).
 * Pink and red always carry different text, never color alone.
 */
export const OUTCOME_LEVEL: Record<Outcome, StatusLevel> = {
  already_current: 'valid',
  success: 'valid',
  success_unverified_before: 'valid',
  unconfirmed: 'urgent',
  written_unconfirmed: 'urgent',
  rolled_back: 'expired',
  failed_unchanged: 'critical',
  failed_not_rolled_back: 'critical',
  rollback_failed: 'critical',
  rejected: 'critical',
}

/** The badge level of a job: running while queued or running, else its outcome's. */
export function jobLevel(job: Pick<PushJob, 'status' | 'outcome'>): StatusLevel {
  if (job.status !== 'done') return 'running'
  return job.outcome ? OUTCOME_LEVEL[job.outcome] : 'unknown'
}

/** W4-g: a job page refreshes (every 3 s) only while the job is queued or running. */
export const POLL_MS = 3000

export function isActive(job: Pick<PushJob, 'status'> | null): boolean {
  return job !== null && job.status !== 'done'
}

/** The agent refused because the device could not be rolled back (M4-Q15): retry with
 * "accept no rollback" is possible. */
export function canRetryAcceptingNoRollback(job: Pick<PushJob, 'outcome' | 'code' | 'accept_no_rollback'>): boolean {
  return job.outcome === 'rejected' && job.code === 'rollback_unavailable' && !job.accept_no_rollback
}

/** Duration in seconds (one decimal) between two ISO times, or null. */
export function seconds(start: string | null, end: string | null): number | null {
  if (!start || !end) return null
  const ms = new Date(end).getTime() - new Date(start).getTime()
  if (Number.isNaN(ms) || ms < 0) return null
  return Math.round(ms / 100) / 10
}

/** The agent's warnings (e.g. chain_incomplete) from a stored result. */
export function warnings(result: Record<string, unknown> | null): string[] {
  const value = result?.warnings
  return Array.isArray(value) ? value.filter((w): w is string => typeof w === 'string') : []
}

// --- impact tree (M4-Q07) ---------------------------------------------------------------------

export type BindingState = 'current' | 'older' | 'not_pushed'

/** Whether the device has the certificate's current version (from the last push). */
export function bindingState(binding: Binding, currentVersionId: string | null): BindingState {
  if (binding.current_version_id === null) return 'not_pushed'
  return binding.current_version_id === currentVersionId ? 'current' : 'older'
}

export interface ImpactSite {
  siteId: string
  bindings: Binding[]
}

/**
 * A certificate's bindings grouped by Site (sorted by Site name, then target and service). A
 * certificate belongs to one customer, so the tree is certificate → customer → Site → target.
 */
export function impactSites(
  bindings: readonly Binding[],
  siteName: (id: string) => string,
): ImpactSite[] {
  const bySite = new Map<string, Binding[]>()
  for (const binding of bindings) {
    const list = bySite.get(binding.site_id) ?? []
    list.push(binding)
    bySite.set(binding.site_id, list)
  }
  return [...bySite.entries()]
    .map(([siteId, list]) => ({
      siteId,
      bindings: [...list].sort(
        (a, b) => a.target_name.localeCompare(b.target_name) || a.service.localeCompare(b.service),
      ),
    }))
    .sort((a, b) => siteName(a.siteId).localeCompare(siteName(b.siteId)))
}
