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

/** Checked after the push and without the new certificate. One that was silent before the push too
 * is told by its own warning. */
function withoutNew(job: ServersJob, server: ServerResult): boolean {
  return !server.gone && server.postcheck?.verdict !== 'match' && !silent(job, server)
}

/** The virtual servers a warning of the result is about; empty for one about the job. */
export function warnedServers(job: ServersJob, code: string): string[] {
  const about: Record<string, (s: ServerResult) => boolean> = {
    confirm_server_gone: (s) => s.gone === true,
    confirm_server_unreachable: (s) => silent(job, s),
    // M5 WP-4u: the SSL Check of a shared certificate is told, it does not decide.
    shared_check_failed: (s) => withoutNew(job, s),
  }
  const applies = about[code]
  return applies ? serverResults(job.result).filter(applies).map((s) => s.server) : []
}

/** Of a `partly_confirmed` push (before M5 WP-4u): the virtual servers without the new
 * certificate. */
export function serversWithoutIt(job: ServersJob): string[] {
  return serverResults(job.result)
    .filter((s) => withoutNew(job, s))
    .map((s) => s.server)
}

/** The names of the objects a cleanup or removal deleted (M5 WP-3c, C-3). */
export function deletedObjects(result: Record<string, unknown> | null): string[] {
  const value = result?.deleted
  return Array.isArray(value) ? value.filter((d): d is string => typeof d === 'string') : []
}

/** The service whose certificate the management connection itself uses, on every kind of device:
 * no force push (M5 WP-4t, T-6). */
export const MANAGEMENT_SERVICE = 'management'

/** What the device itself said about the certificate a service uses (M5 WP-4t, T-14). */
export interface DeviceCertificate {
  /** The object's name; null when the service used none. */
  name: string | null
  /** The values this kind of device reports, by the key of their label. */
  values: { key: 'sha256' | 'serial' | 'sha1' | 'public_key'; value: string }[]
}

/** The certificate read from the device before (`previous`) or after (`current`) a push. */
export function deviceCertificate(
  result: Record<string, unknown> | null,
  when: 'previous' | 'current',
): DeviceCertificate | null {
  const record = result?.[when] as
    | { object_name?: string | null; fingerprint?: string | null; details?: Record<string, unknown> }
    | null
    | undefined
  if (!record) return null
  const told = {
    sha256: record.fingerprint,
    serial: record.details?.serial,
    sha1: record.details?.sha1,
    public_key: record.details?.public_key,
  }
  const values = (['sha256', 'serial', 'sha1', 'public_key'] as const).flatMap((key) => {
    const value = told[key]
    return typeof value === 'string' && value ? [{ key, value }] : []
  })
  return { name: record.object_name ?? null, values }
}

// --- binding version state --------------------------------------------------------------------

export type BindingState = 'current' | 'older' | 'not_pushed'

/** Whether the device has the certificate's current version (from the last push). */
export function bindingState(binding: Binding, currentVersionId: string | null): BindingState {
  if (binding.current_version_id === null) return 'not_pushed'
  return binding.current_version_id === currentVersionId ? 'current' : 'older'
}
