import { api } from './client'
import type { ScopeUsage } from './targets'

/** Push jobs (M4 WP-2b; the history and "push now" screens are WP-4b). */

/** `remove`: take the certificate off the device when its binding is deleted (WP-7). */
export const JOB_TYPES = ['push', 'cleanup', 'remove'] as const
export type PushJobType = (typeof JOB_TYPES)[number]
export type PushStatus = 'queued' | 'running' | 'done'
export type PushTrigger = 'manual' | 'retry' | 'schedule'

export const OUTCOMES = [
  'already_current',
  'success',
  'success_unverified_before',
  // M5 WP-4m: some of the virtual servers sharing the certificate present it, not all.
  'partly_confirmed',
  'rolled_back',
  'rollback_failed',
  'unconfirmed',
  'failed_unchanged',
  'failed_not_rolled_back',
  'written_unconfirmed',
  'rejected',
] as const
export type Outcome = (typeof OUTCOMES)[number]

export interface PushJob {
  id: string
  tenant_id: string
  site_id: string
  job_type: PushJobType
  status: PushStatus
  outcome: Outcome | null
  /** Why (refused, failed, rollback failed …): a fixed code, never a device's text. */
  code: string | null
  trigger: PushTrigger
  target_id: string
  target_name: string
  target_kind: string
  service: string
  /** The binding's scope when the job was created (M5 WP-1); empty when it has none. */
  scope: Record<string, string | number | boolean>
  binding_id: string
  certificate_id: string
  certificate_name: string | null
  version_id: string
  version_no: number | null
  requested_by: string | null
  retry_of: string | null
  attempt: number
  accept_no_rollback: boolean
  /** Force push (M5 WP-4t): the SSL Check neither stopped nor rolled back the push. */
  force: boolean
  pre_fingerprint: string | null
  post_fingerprint: string | null
  next_retry_at: string | null
  created_at: string
  started_at: string | null
  finished_at: string | null
  /** Where the scope is used, from the target's last device read (M5 WP-4j); it may be newer
   * than the job. */
  usage?: ScopeUsage | null
  /** The binding adds a certificate beside others (M5 WP-4k). */
  adds_entry?: boolean
}

export interface PushStep {
  seq: number
  step: string
  started_at: string
  finished_at: string
  ok: boolean
  code: string | null
  detail: string | null
}

export interface PushJobDetail extends PushJob {
  steps: PushStep[]
  /** The agent's result message (no secrets): warnings, deleted objects and the checks. */
  result: Record<string, unknown> | null
}

export interface PushJobPage {
  items: PushJob[]
  total: number
}

export interface PushJobFilter {
  target_id?: string | null
  binding_id?: string | null
  certificate_id?: string | null
  outcome?: Outcome | null
  status?: PushStatus | null
  job_type?: PushJobType | null
}

/** What "push now" needs of a binding (a push job carries the same fields). */
export interface PushBinding {
  id: string
  certificate_id: string
  certificate_name: string
  target_name: string
  service: string
  scope: Record<string, string | number | boolean>
  usage?: ScopeUsage | null
  adds_entry?: boolean
}

export interface PushRequest {
  /** Default: the certificate's current version. */
  version_id?: string | null
  /** M4-Q15: push even if the device could not be rolled back (audited). */
  accept_no_rollback?: boolean
  /** M5 WP-4t: go on whatever the SSL Check says (audited); not for the management interface. */
  force?: boolean
}

export const pushApi = {
  push: (bindingId: string, body: PushRequest) =>
    api<PushJob>(`/api/bindings/${encodeURIComponent(bindingId)}/push`, {
      method: 'POST',
      body,
    }),
  /** WP-7: delete the binding and take its certificate off the device (a `remove` job; the
   * binding is deleted when the job succeeds). */
  removeFromDevice: (bindingId: string) =>
    api<PushJob>(`/api/bindings/${encodeURIComponent(bindingId)}/remove`, { method: 'POST' }),
  list: (filter: PushJobFilter, limit: number, offset: number) =>
    api<PushJobPage>('/api/push-jobs', { query: { ...filter, limit, offset } }),
  /** `background`: the page polling a running job (does not extend the idle logout). */
  get: (jobId: string, background = false) =>
    api<PushJobDetail>(`/api/push-jobs/${encodeURIComponent(jobId)}`, { background }),
}
