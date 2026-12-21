import type { Certificate } from './certificates'
import { api } from './client'
import type { Outcome, PushStatus } from './pushJobs'
import type { Binding, Target } from './targets'

/**
 * Certificate topology (UI v2 WP-4): read-only views of one certificate or one push target
 * with their bindings. Scope is that of the binding lists (cert.read, Site and tenant filtered
 * by the API; out of scope is 404).
 */

/** The binding's most recent push job; cleanup and remove jobs are not counted. */
export interface TopologyJob {
  id: string
  status: PushStatus
  outcome: Outcome | null
  code: string | null
  created_at: string
  finished_at: string | null
}

/** Where a binding's scope is used on the device, from the target's last device read (M5
 * WP-2e); stored data, not live. */
export interface TopologyUsage {
  used_by: string[]
  read_at: string
}

export interface TopologyBinding extends Binding {
  last_job: TopologyJob | null
  /** Null when the target was never read or the read does not list this scope. */
  usage?: TopologyUsage | null
}

export interface TopologySite {
  id: string
  name: string
}

/** Certificate → bindings → targets (only the targets the caller can read). */
export interface CertificateTopology {
  certificate: Certificate
  bindings: TopologyBinding[]
  targets: Target[]
  sites: TopologySite[]
}

/** Target → bindings → certificates. `certificates` holds the bound certificates the caller
 * can read; a binding whose certificate is missing there shows its name only. */
export interface TargetTopology {
  target: Target
  bindings: TopologyBinding[]
  certificates: Certificate[]
  sites: TopologySite[]
}

/** Every binding the caller can read (the page's default view), at most `limit` of them, by
 * certificate name, target name and service; `total` counts them all. */
export interface OverviewTopology {
  bindings: TopologyBinding[]
  certificates: Certificate[]
  targets: Target[]
  sites: TopologySite[]
  total: number
  limit: number
}

const id = (value: string) => encodeURIComponent(value)

export const topologyApi = {
  overview: () => api<OverviewTopology>('/api/topology/overview'),
  certificate: (certificateId: string) =>
    api<CertificateTopology>(`/api/topology/certificates/${id(certificateId)}`),
  target: (targetId: string) => api<TargetTopology>(`/api/topology/targets/${id(targetId)}`),
}
