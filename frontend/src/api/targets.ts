import { api } from './client'

/**
 * Push targets and bindings (M4 WP-2a, WP-5a). Credentials are write-only: nothing here can
 * read one back; a target only says whether one is set and when.
 */

/** A JSON Schema property, as the API returns a device kind's parameter / credential format. */
export interface SchemaProperty {
  type?: string
  title?: string
  description?: string
  pattern?: string
  format?: string
  minLength?: number
  maxLength?: number
  minimum?: number
  maximum?: number
  enum?: unknown[]
  writeOnly?: boolean
  default?: unknown
}

export interface ObjectSchema {
  type?: string
  title?: string
  description?: string
  properties?: Record<string, SchemaProperty>
  required?: string[]
}

export interface DeviceKind {
  kind: string
  default_port: number
  services: string[]
  params: ObjectSchema
  credential: ObjectSchema
  /** The service whose certificate the management API presents (pins follow it). */
  management_service: string | null
}

export interface Target {
  id: string
  tenant_id: string
  site_id: string
  name: string
  kind: string
  host: string
  port: number
  ip: string | null
  params: Record<string, unknown>
  credential_set: boolean
  credential_set_at: string | null
  /** SHA-256 of the management certificate's leaf, lower-case hex. */
  tls_pins: string[]
  ssh_host_key_set: boolean
  locked_at: string | null
  lock_code: string | null
  lock_job_id: string | null
  binding_count: number
  created_at: string
  updated_at: string
}

export interface TargetCreate {
  site_id: string
  name: string
  kind: string
  host: string
  port?: number | null
  ip?: string | null
  params: Record<string, unknown>
}

/** Absent fields stay; `ip: null` removes the address; `params` replaces all parameters. */
export interface TargetUpdate {
  site_id?: string
  name?: string
  host?: string
  port?: number
  ip?: string | null
  params?: Record<string, unknown>
}

export interface TargetFilter {
  tenant_id?: string
  site_id?: string
  kind?: string
}

export interface PinCandidate {
  ip: string
  result: string
  fingerprint: string | null
  subject: string | null
  issuer: string | null
  not_after: string | null
}

export interface PinsFetchResult {
  host: string
  port: number
  addresses: PinCandidate[]
  error: string | null
}

export interface Binding {
  id: string
  tenant_id: string
  target_id: string
  target_name: string
  target_kind: string
  site_id: string
  service: string
  certificate_id: string
  certificate_name: string
  /** `host:port@ip`, the address the check after a push connects to. */
  confirm: string | null
  current_version_id: string | null
  observed_fingerprint: string | null
  observed_at: string | null
  agent_id: string | null
  created_at: string
  updated_at: string
}

export interface BindingCreate {
  service: string
  certificate_id: string
  confirm?: string | null
}

/** Absent fields stay; `confirm: null` removes the confirmation address. */
export interface BindingUpdate {
  certificate_id?: string
  confirm?: string | null
}

/** Matches PINS_MAX of the backend (app/models/target.py). */
export const PINS_MAX = 10

const id = (value: string) => encodeURIComponent(value)

export const targetsApi = {
  deviceKinds: () => api<DeviceKind[]>('/api/device-kinds'),
  list: (filter: TargetFilter = {}) => api<Target[]>('/api/targets', { query: { ...filter } }),
  get: (targetId: string) => api<Target>(`/api/targets/${id(targetId)}`),
  create: (body: TargetCreate) => api<Target>('/api/targets', { method: 'POST', body }),
  update: (targetId: string, body: TargetUpdate) =>
    api<Target>(`/api/targets/${id(targetId)}`, { method: 'PATCH', body }),
  remove: (targetId: string) => api<void>(`/api/targets/${id(targetId)}`, { method: 'DELETE' }),
  setCredential: (targetId: string, credential: Record<string, unknown>) =>
    api<void>(`/api/targets/${id(targetId)}/credential`, {
      method: 'PUT',
      body: { credential },
    }),
  fetchPins: (targetId: string) =>
    api<PinsFetchResult>(`/api/targets/${id(targetId)}/pins/fetch`, { method: 'POST' }),
  setPins: (targetId: string, pins: string[]) =>
    api<Target>(`/api/targets/${id(targetId)}/pins`, { method: 'PUT', body: { pins } }),
  unlock: (targetId: string, reason: string) =>
    api<Target>(`/api/targets/${id(targetId)}/unlock`, { method: 'POST', body: { reason } }),
  bindings: (targetId: string) => api<Binding[]>(`/api/targets/${id(targetId)}/bindings`),
  certificateBindings: (certificateId: string) =>
    api<Binding[]>(`/api/certificates/${id(certificateId)}/bindings`),
  createBinding: (targetId: string, body: BindingCreate) =>
    api<Binding>(`/api/targets/${id(targetId)}/bindings`, { method: 'POST', body }),
  updateBinding: (bindingId: string, body: BindingUpdate) =>
    api<Binding>(`/api/bindings/${id(bindingId)}`, { method: 'PATCH', body }),
  removeBinding: (bindingId: string) =>
    api<void>(`/api/bindings/${id(bindingId)}`, { method: 'DELETE' }),
}
