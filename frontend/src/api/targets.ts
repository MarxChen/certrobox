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
  /** Services whose certificate can be taken off the device when the binding is deleted
   * (a factory default is registered, WP-7, or it is deleted when unused, M5 WP-2b). */
  removable_services: string[]
  /** Of those, the services whose certificate is deleted only when nothing on the device
   * uses it (M5 WP-2b, W2b-b). */
  remove_when_unused?: string[]
  /** Services one device can have several of, with the format of the scope that tells them
   * apart (M5 WP-1), e.g. a VDOM. Services not listed take no scope. */
  scopes: Record<string, ObjectSchema>
  /** The scope options can be read from the device (M5 WP-2b, W2b-a). */
  inventory?: boolean
  /** Services whose certificate several servers of the device present, each with an SSL Check
   * address of its own (FortiADC virtual servers, M5 WP-4m). */
  checks_per_server?: string[]
  /** Services whose bindings may add a certificate beside those there (SNI, M5 WP-4k), with the
   * scope field that numbers them. */
  adds_entry?: Record<string, string>
  /** Services whose bindings may keep their certificate where the whole device can use it (M5
   * WP-4p): the scope field that names places, and the value of the shared one. */
  shared_places?: Record<string, [string, string]>
  /** Services whose certificate no client sees (M5 WP-4n): they take no SSL Check address. */
  unseen?: string[]
}

/** One scope a binding may take, as the device reported it (M5 WP-2b). */
export interface ScopeOption {
  scope: BindingScope
  /** Public facts, e.g. `certificate` (in use now), `sni` (the policy's SNI configuration). */
  details: Record<string, string>
  /** Where the option is used, e.g. the server policies using an SNI configuration. */
  used_by: string[]
  /** Why a binding here would be refused (`no_https`, `multiple_certificates` ...). */
  unsupported: string | null
}

export interface InventoryObject {
  name: string
  managed: boolean
  references: number | null
  used_by: string[]
}

export interface InventoryRecord {
  scopes: Record<string, ScopeOption[]>
  objects: InventoryObject[]
  truncated: boolean
}

/** A target's last read of what it offers; `inventory` null = never read. */
export interface TargetInventory {
  supported: boolean
  read_at: string | null
  inventory: InventoryRecord | null
  /** The certificates of the read that are in the certificate library (M5 WP-4j); only those a
   * binding of this target could have. */
  certificates?: KnownCertificate[]
}

/** A certificate on the device that is in the certificate library. */
export interface KnownCertificate {
  /** Its name on the device. */
  object_name: string
  certificate_id: string
  certificate_name: string
  /** Null when the read does not tell which version it is. */
  version_no: number | null
}

/** Where a scope is used on the device, from the target's last device read (M5 WP-2e); stored
 * data, not live. */
export interface ScopeUsage {
  used_by: string[]
  read_at: string
  /** FortiADC (M5 WP-4l): where each virtual server of `used_by` listens and whether its client
   * SSL profile requires SNI; null where the read does not tell, empty when it tells for none. */
  addresses?: (string | null)[]
  client_sni?: (boolean | null)[]
  /** Likewise the client SSL profile of each (M5 WP-4m). */
  profiles?: (string | null)[]
  /** Of a group's several certificates (SNI, M5 WP-4k), the one for clients that ask for none of
   * their domains. */
  is_default?: boolean
  /** How many certificates the group has on the device (M5 WP-4q), bound here or not. */
  certificates?: number
}

/** Whether deleting a binding can also remove its certificate from the device (M5 WP-2b). */
export interface RemovalCheck {
  /** `restore` (M5 WP-4c): the place still uses the certificate; the removal puts back what it
   * used before the push, then deletes the certificate. `take_back` (M5 WP-4k): it deletes the
   * group member the push added, then the certificate; with `restore_group` the group too, which
   * the push created (M5 WP-4p). */
  mode: 'factory' | 'unused' | 'restore' | 'take_back' | 'unsupported'
  read_at: string | null
  /** For `unused`: null until the device has been read. */
  removable: boolean | null
  reason: 'still_bound' | 'still_used' | 'previous_gone' | 'group_shared' | null
  /** What the removal puts back if the place still uses the certificate: the certificate and,
   * when the push created the group (FortiADC), the group it replaced. */
  restore_object: string | null
  restore_group: string | null
  /** The place had no certificate before the push: the removal leaves it without one (M5 WP-4n). */
  restore_empty?: boolean
  scope_found: boolean | null
  objects: { name: string; present: boolean; references: number | null; used_by: string[] }[]
}

/** A binding's scope (M5 WP-1): public values, fixed once the binding is created. */
export type BindingScope = Record<string, string | number | boolean>

/** Where a pin's names came from (M5 WP-2c): read from the device, the version a push pinned,
 * a new certificate a job pinned by itself (WP-4t), or found in the tenant's certificate
 * library; null when unknown. */
export type PinSource = 'fetch' | 'push' | 'auto' | 'library'

/** What one pinned certificate is. The API never takes this text from the client. */
export interface PinInfo {
  fingerprint: string
  subject: string | null
  issuer: string | null
  not_after: string | null
  /** The certificate list's rule for the target's tenant; null without an expiry date. */
  expiry_status: 'expired' | 'urgent' | 'soon' | 'valid' | null
  source: PinSource | null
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
  /** The credential's fields that are not secret (e.g. the Proxmox VE token ID), WP-4c. Empty
   * for a credential set before WP-4c until it is entered again. */
  credential_public: Record<string, unknown>
  /** SHA-256 of the management certificate's leaf, lower-case hex. */
  tls_pins: string[]
  /** One entry per pin, in the order of tls_pins (M5 WP-2c). */
  tls_pin_info: PinInfo[]
  /** When a job last pinned a new management certificate by itself (M5 WP-4t), until a person
   * sets the pins. */
  tls_pins_auto_at?: string | null
  /** No job may do so: the management address changed since a person set the pins. */
  tls_pins_hold?: boolean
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
  /** Name, host or IP address contains these words (UI v2 WP-5). */
  q?: string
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

/** The binding's SSL Check state (WP-4c, F-5). */
export const CHECK_STATES = [
  'match',
  'older',
  'mismatch',
  'unreachable',
  'not_checked',
  'not_set',
] as const
export type CheckState = (typeof CHECK_STATES)[number]

/** The SSL Check of one server of a binding (M5 WP-4m); `server` as `ScopeUsage.used_by` names
 * it. The fields mean the same as the binding's own. */
export interface ServerCheck {
  server: string
  confirm: string | null
  check_state: CheckState
  check_result: string | null
  checked_at: string | null
  observed_fingerprint: string | null
  observed_at: string | null
}

export interface Binding {
  id: string
  tenant_id: string
  target_id: string
  target_name: string
  target_kind: string
  site_id: string
  service: string
  /** Empty for services without a scope. */
  scope: BindingScope
  /** The push added (or will add) this place beside others (M5 WP-4k); it never replaces one. */
  adds_entry?: boolean
  /** The certificate is kept where the whole device can use it (M5 WP-4p; fixed as well). */
  shared_store?: boolean
  certificate_id: string
  certificate_name: string
  /** The SSL Check address as entered (`host`, `host:port`, `host@ip:port`); null = empty. */
  confirm: string | null
  /** The address actually checked: empty on the management service = the target's own
   * address (WP-4c); null = not set. */
  check_address: string | null
  check_state: CheckState
  /** `ok` or why the last check measured nothing (probe result codes). */
  check_result: string | null
  checked_at: string | null
  /** One per server with a check of its own (M5 WP-4m); the binding's `check_state` is then the
   * worst of them. */
  checks?: ServerCheck[]
  current_version_id: string | null
  observed_fingerprint: string | null
  observed_at: string | null
  agent_id: string | null
  created_at: string
  updated_at: string
  /** Null when the target was never read or the read does not list this scope. */
  usage?: ScopeUsage | null
}

/** An SSL Check address of one server; null = not checked. */
export interface ServerConfirm {
  server: string
  confirm: string | null
}

export interface BindingCreate {
  service: string
  scope?: Record<string, unknown>
  adds_entry?: boolean
  shared_store?: boolean
  certificate_id: string
  confirm?: string | null
  /** Instead of `confirm` for the services in `checks_per_server`. */
  confirms?: ServerConfirm[]
}

/** Absent fields stay; `confirm: null` removes the confirmation address; `confirms` replaces
 * all addresses. */
export interface BindingUpdate {
  certificate_id?: string
  confirm?: string | null
  confirms?: ServerConfirm[]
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
  /** "SSL Check now" (WP-4c): one read-only TLS handshake; returns the updated binding. With
   * `server` (M5 WP-4m), at that server's address. */
  checkBinding: (bindingId: string, server: string | null = null) =>
    api<Binding>(`/api/bindings/${id(bindingId)}/check`, {
      method: 'POST',
      query: { server },
    }),
  /** The target's last read of its scope options and certificates (M5 WP-2b). */
  inventory: (targetId: string) => api<TargetInventory>(`/api/targets/${id(targetId)}/inventory`),
  /** Read the device now (the agent logs in; read-only). A device failure is a 502. */
  readInventory: (targetId: string) =>
    api<TargetInventory>(`/api/targets/${id(targetId)}/inventory`, { method: 'POST' }),
  removalCheck: (bindingId: string) =>
    api<RemovalCheck>(`/api/bindings/${id(bindingId)}/removal`),
}
