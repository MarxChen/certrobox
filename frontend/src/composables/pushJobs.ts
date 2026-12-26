/**
 * Push results on screen (M4 WP-4b): the DS v1.3 status level of each outcome (M4-Q06), when a
 * job page keeps refreshing (W4-g), and whether a device has a certificate's current version
 * (the impact tree of M4-Q07 became the topology page, UI v2 WP-4).
 */

import type { Binding } from '@/api/targets'
import type { Outcome, PushJob, PushJobDetail } from '@/api/pushJobs'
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
  partly_confirmed: 'urgent',
  unconfirmed: 'urgent',
  written_unconfirmed: 'urgent',
  rolled_back: 'expired',
  failed_unchanged: 'critical',
  failed_not_rolled_back: 'critical',
  rollback_failed: 'critical',
  rejected: 'critical',
}

/** M5 WP-3b (B-2): the code of a `written_unconfirmed` result when the agent read the device's
 * setting back (no SSL Check address) and it names the new certificate. */
export const BINDING_VERIFIED = 'binding_verified'

type JobResult = Pick<PushJob, 'status' | 'outcome'> & { code?: string | null }

export function confirmedBySetting(job: JobResult): boolean {
  return (
    job.status === 'done' && job.outcome === 'written_unconfirmed' && job.code === BINDING_VERIFIED
  )
}

/** The key of a finished job's result under `push.outcomes` (null while queued or running):
 * its outcome, or `written_verified` for a write the device's setting confirms. */
export function outcomeKey(job: JobResult): string | null {
  if (job.status !== 'done' || !job.outcome) return null
  return confirmedBySetting(job) ? 'written_verified' : job.outcome
}

/** The badge level of a job: running while queued or running, else its outcome's (a write
 * the device's setting confirms is green, like one an SSL Check confirmed, WP-2f K-3). */
export function jobLevel(job: JobResult): StatusLevel {
  if (job.status !== 'done') return 'running'
  if (confirmedBySetting(job)) return 'valid'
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

/** What a push found at one virtual server (M5 WP-4m). */
interface ServerResult {
  server: string
  gone?: boolean
  precheck?: { verdict?: string } | null
  postcheck?: { verdict?: string } | null
}

function serverResults(result: Record<string, unknown> | null): ServerResult[] {
  const value = result?.servers
  return Array.isArray(value)
    ? value.filter((s): s is ServerResult => typeof (s as ServerResult | null)?.server === 'string')
    : []
}

type ServersJob = Pick<PushJobDetail, 'job_type' | 'result'>

/** Never reached by the job: says nothing about a push. For a removal, where only the end
 * counts, not reached afterwards. */
function silent(job: ServersJob, server: ServerResult): boolean {
  const checks = job.job_type === 'remove' ? [server.postcheck] : [server.precheck, server.postcheck]
  const made = checks.filter((c) => c != null)
  return !server.gone && made.length > 0 && made.every((c) => c.verdict === 'unreachable')
}

/** The virtual servers a warning of the result is about; empty for one about the job. */
export function warnedServers(job: ServersJob, code: string): string[] {
  const about: Record<string, (s: ServerResult) => boolean> = {
    confirm_server_gone: (s) => s.gone === true,
    confirm_server_unreachable: (s) => silent(job, s),
  }
  const applies = about[code]
  return applies ? serverResults(job.result).filter(applies).map((s) => s.server) : []
}

/** Of a `partly_confirmed` push: the virtual servers without the new certificate. One that was
 * silent before the push too is told by its warning. */
export function serversWithoutIt(job: ServersJob): string[] {
  return serverResults(job.result)
    .filter((s) => !s.gone && s.postcheck?.verdict !== 'match' && !silent(job, s))
    .map((s) => s.server)
}

/** The names of the objects a cleanup or removal deleted (M5 WP-3c, C-3). */
export function deletedObjects(result: Record<string, unknown> | null): string[] {
  const value = result?.deleted
  return Array.isArray(value) ? value.filter((d): d is string => typeof d === 'string') : []
}

// --- binding version state --------------------------------------------------------------------

export type BindingState = 'current' | 'older' | 'not_pushed'

/** Whether the device has the certificate's current version (from the last push). */
export function bindingState(binding: Binding, currentVersionId: string | null): BindingState {
  if (binding.current_version_id === null) return 'not_pushed'
  return binding.current_version_id === currentVersionId ? 'current' : 'older'
}
