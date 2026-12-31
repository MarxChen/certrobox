/**
 * Push targets (M4 WP-4a): forms built from a device kind's format (W4-e) and pin helpers.
 *
 * The API publishes each kind's parameter and credential format as JSON Schema; the forms are
 * built from it, so a new kind of device needs no front-end change. The checks here only help
 * the person: the API validates every field again and is the only authority.
 */

import type {
  BindingScope,
  DeviceKind,
  InventoryRecord,
  ObjectSchema,
  PinInfo,
  RemovalCheck,
  SchemaProperty,
  ScopeOption,
  Target,
} from '@/api/targets'

export type FieldType = 'string' | 'integer' | 'boolean' | 'select'

export interface FormField {
  name: string
  /** The schema's own title; the page prefers a translated label (targets.fields.<name>). */
  title: string
  type: FieldType
  required: boolean
  /** Write-only secret (a password box; never filled from the server). */
  secret: boolean
  pattern: RegExp | null
  minLength: number | null
  maxLength: number | null
  minimum: number | null
  maximum: number | null
  options: string[]
  /** What the API stores when the field is left out; the form starts with it (M5 WP-2k). */
  default: FieldValue
}

export type FieldValue = string | number | boolean | null

export type FieldProblem = 'required' | 'pattern' | 'too_short' | 'too_long' | 'range'

function regex(pattern: string | undefined): RegExp | null {
  if (!pattern) return null
  try {
    // JSON Schema patterns are not anchored; the backend's (pydantic) are, with ^…$.
    return new RegExp(pattern, 'u')
  } catch {
    return null
  }
}

function fieldType(prop: SchemaProperty): FieldType {
  if (Array.isArray(prop.enum) && prop.enum.length > 0) return 'select'
  if (prop.type === 'integer' || prop.type === 'number') return 'integer'
  if (prop.type === 'boolean') return 'boolean'
  return 'string'
}

function fieldDefault(value: unknown): FieldValue {
  return typeof value === 'string' || typeof value === 'number' || typeof value === 'boolean'
    ? value
    : null
}

/** The fields of an object schema, in the schema's order. */
export function schemaFields(schema: ObjectSchema | null | undefined): FormField[] {
  const required = new Set(schema?.required ?? [])
  return Object.entries(schema?.properties ?? {}).map(([name, prop]) => ({
    name,
    title: prop.title ?? name,
    type: fieldType(prop),
    required: required.has(name),
    secret: prop.writeOnly === true || prop.format === 'password',
    pattern: regex(prop.pattern),
    minLength: prop.minLength ?? null,
    maxLength: prop.maxLength ?? null,
    minimum: prop.minimum ?? null,
    maximum: prop.maximum ?? null,
    options: (prop.enum ?? []).map((v) => String(v)),
    default: fieldDefault(prop.default),
  }))
}

/** Whether a service of the kind can take one more binding: a service with a scope (M5 WP-1,
 * e.g. one per VDOM) always can, the others only once per target. The API checks again. */
export function serviceAvailable(
  kind: Pick<DeviceKind, 'scopes'> | null | undefined,
  service: string,
  taken: readonly string[],
): boolean {
  return Object.hasOwn(kind?.scopes ?? {}, service) || !taken.includes(service)
}

/** The form's first values: the target's own when editing, else the schema's default (M5 WP-2k:
 * what the API would store is shown), else empty. Never a secret. */
export function initialValues(
  fields: readonly FormField[],
  current: Record<string, unknown> = {},
): Record<string, FieldValue> {
  const values: Record<string, FieldValue> = {}
  for (const field of fields) {
    const value = field.secret ? undefined : (current[field.name] ?? field.default)
    if (field.type === 'boolean') values[field.name] = value === true
    else if (field.type === 'integer') values[field.name] = typeof value === 'number' ? value : null
    else values[field.name] = typeof value === 'string' ? value : ''
  }
  return values
}

/** The target's parameters for its page: those its kind still has (M5 WP-4c T-3: `create_group`
 * moved to the binding form, but older targets may have it stored). All when the kind is not
 * known. */
export function shownParams(
  schema: ObjectSchema | null | undefined,
  stored: Record<string, unknown>,
): Record<string, unknown> {
  if (!schema) return stored
  const known = new Set(schemaFields(schema).map((f) => f.name))
  return Object.fromEntries(Object.entries(stored).filter(([name]) => known.has(name)))
}

function isEmpty(value: FieldValue | undefined): boolean {
  return value === null || value === undefined || (typeof value === 'string' && value.trim() === '')
}

/** What is wrong with one value, or null. */
export function fieldProblem(field: FormField, value: FieldValue | undefined): FieldProblem | null {
  if (isEmpty(value)) return field.required && field.type !== 'boolean' ? 'required' : null
  if (field.type === 'integer') {
    if (typeof value !== 'number') return 'range'
    if (field.minimum !== null && value < field.minimum) return 'range'
    if (field.maximum !== null && value > field.maximum) return 'range'
    return null
  }
  if (typeof value !== 'string') return null
  // Secrets are sent as typed; other text is trimmed (the backend strips it too).
  const text = field.secret ? value : value.trim()
  if (field.minLength !== null && text.length < field.minLength) return 'too_short'
  if (field.maxLength !== null && text.length > field.maxLength) return 'too_long'
  if (field.pattern && !field.pattern.test(text)) return 'pattern'
  return null
}

export function problems(
  fields: readonly FormField[],
  values: Record<string, FieldValue>,
): Record<string, FieldProblem> {
  const found: Record<string, FieldProblem> = {}
  for (const field of fields) {
    const problem = fieldProblem(field, values[field.name])
    if (problem) found[field.name] = problem
  }
  return found
}

/** The body to send: empty optional fields left out, text trimmed (secrets as typed). */
export function toBody(
  fields: readonly FormField[],
  values: Record<string, FieldValue>,
): Record<string, unknown> {
  const body: Record<string, unknown> = {}
  for (const field of fields) {
    const value = values[field.name]
    if (isEmpty(value)) continue
    body[field.name] = typeof value === 'string' && !field.secret ? value.trim() : value
  }
  return body
}

/** Blank every value (after a credential is sent, nothing of it stays in the page). */
export function clearValues(values: Record<string, FieldValue>): void {
  for (const key of Object.keys(values)) {
    const value = values[key]
    values[key] = typeof value === 'boolean' ? false : typeof value === 'number' ? null : ''
  }
}

/**
 * Whether a target's host is an IP literal (IPv4 dotted quad, or IPv6 with colons, optionally
 * in brackets). Such a host needs no registered IP (WP-4c): it is already the address.
 */
export function isIpLiteral(text: string): boolean {
  const host = text.trim().replace(/^\[(.*)\]$/, '$1')
  const v4 = /^(\d{1,3})\.(\d{1,3})\.(\d{1,3})\.(\d{1,3})$/.exec(host)
  if (v4) return v4.slice(1).every((part) => Number(part) <= 255)
  return host.includes(':') && /^[0-9a-fA-F:.]+$/.test(host)
}

// --- pins ---------------------------------------------------------------------------------

/**
 * A SHA-256 fingerprint as people copy it (upper or lower case, with or without colons or
 * spaces) to the API's form: 64 lower-case hex digits, or null when it is not one.
 */
export function normalizeFingerprint(text: string): string | null {
  const hex = text.replace(/[\s:]/g, '').toLowerCase()
  return /^[0-9a-f]{64}$/.test(hex) ? hex : null
}

/** The pins after adding one: no duplicates, at most `max` (the oldest dropped first). */
export function withPin(pins: readonly string[], pin: string, max: number): string[] {
  const next = [...pins.filter((p) => p !== pin), pin]
  return next.slice(Math.max(0, next.length - max))
}

export function withoutPin(pins: readonly string[], pin: string): string[] {
  return pins.filter((p) => p !== pin)
}

/** One row of the pins table: the pin and what the API knows about it (M5 WP-2c). */
export type PinRow = PinInfo

/** The pins in their own order, each with the API's information or blank (never guessed). */
export function pinRows(target: Pick<Target, 'tls_pins' | 'tls_pin_info'>): PinRow[] {
  const info = new Map((target.tls_pin_info ?? []).map((entry) => [entry.fingerprint, entry]))
  return target.tls_pins.map(
    (fingerprint) =>
      info.get(fingerprint) ?? {
        fingerprint,
        subject: null,
        issuer: null,
        not_after: null,
        expiry_status: null,
        source: null,
      },
  )
}

/** The expiry status worth a badge beside the date: valid and unknown dates get none. */
export function pinExpiryWarning(row: PinRow): 'expired' | 'urgent' | 'soon' | null {
  const status = row.expiry_status
  return status === 'expired' || status === 'urgent' || status === 'soon' ? status : null
}

// --- target state -------------------------------------------------------------------------

/** What still keeps a target from being pushed to, in the order to fix it. */
export type TargetGap = 'locked' | 'credential' | 'pins'

/** WP-7: deleting this binding may also take its certificate off the device — the kind has a
 * factory default for the service, and the person may both manage targets and push. */
export function canRemoveFromDevice(
  kind: { removable_services: readonly string[] } | null | undefined,
  service: string,
  allowed: { manage: boolean; push: boolean },
): boolean {
  return allowed.manage && allowed.push && (kind?.removable_services ?? []).includes(service)
}

// --- what the device offers (M5 WP-2b) ----------------------------------------------------

/** The scope form's values for an option picked from the device: every field from empty,
 * then the option's values (M5 WP-2i: a root option carries no `adom` / `vdom`, so one
 * picked before must not leave its own). */
export function pickedValues(
  fields: readonly FormField[],
  scope: BindingScope,
): Record<string, FieldValue> {
  const values = initialValues(fields)
  for (const field of fields) {
    const value = scope[field.name]
    if (value === undefined) continue
    values[field.name] = field.type === 'string' || field.type === 'select' ? String(value) : value
  }
  return values
}

/** The FortiWeb ADOM a scope is in (M5 WP-2i): `root` without one. */
export function adomOf(scope: BindingScope): string {
  return String(scope.adom ?? 'root')
}

/** Whether a FortiWeb target's `adoms` parameter names an ADOM besides root (WP-2j: the list
 * is kept as typed, root included). */
export function listsOtherAdoms(adoms: unknown): boolean {
  return (
    typeof adoms === 'string' &&
    adoms.split(',').some((name) => name.trim() !== '' && name.trim() !== 'root')
  )
}

/** Two scopes name the same place (same keys and values, in any order). */
export function sameScope(a: BindingScope, b: BindingScope): boolean {
  const keys = Object.keys(a)
  return keys.length === Object.keys(b).length && keys.every((k) => Object.hasOwn(b, k) && b[k] === a[k])
}

/** The read options of a service (empty when never read or the service has none). */
export function inventoryOptions(
  inventory: InventoryRecord | null | undefined,
  service: string | null,
): ScopeOption[] {
  return service === null ? [] : (inventory?.scopes[service] ?? [])
}

/** One FortiGate VDOM with the SSL VPN and authentication settings read there (M5 WP-3). */
export interface VdomRow {
  vdom: string
  sslvpn: ScopeOption | null
  auth: ScopeOption | null
}

/** The `sslvpn` and `auth` options of a FortiGate inventory, one row per VDOM, in the order
 * the device listed them. */
export function vdomRows(inventory: InventoryRecord | null | undefined): VdomRow[] {
  const rows = new Map<string, VdomRow>()
  for (const service of ['sslvpn', 'auth'] as const) {
    for (const option of inventoryOptions(inventory, service)) {
      const vdom = String(option.scope.vdom ?? 'root')
      const row = rows.get(vdom) ?? { vdom, sslvpn: null, auth: null }
      row[service] = option
      rows.set(vdom, row)
    }
  }
  return [...rows.values()]
}

/** A stable key of a scope, for a select's value. */
export function scopeKey(scope: BindingScope): string {
  return JSON.stringify(Object.keys(scope).sort().map((k) => [k, scope[k]]))
}

/** The services whose place serves clients only through what uses it (`used_by`): a FortiWeb SNI
 * configuration through server policies, a FortiADC certificate group through virtual servers
 * (M5 WP-4). With the keys of their texts in `topology.node`; `unused` also in
 * `bindings.inventory`. No `usedBy` text: the place itself is shown by what uses it (WP-4j). */
const SERVED_THROUGH: Record<string, { usedBy: string | null; unused: string }> = {
  sni: { usedBy: 'usedBy', unused: 'unused' },
  cert_group: { usedBy: null, unused: 'unusedGroup' },
  // A real server SSL profile through the real server pools of virtual servers (M5 WP-4n).
  server_ssl: { usedBy: 'usedByServers', unused: 'unusedProfile' },
}

/** The text keys of a service served through something else, or null for the others. */
export function servedThrough(
  service: string | null | undefined,
): { usedBy: string | null; unused: string } | null {
  return service != null && Object.hasOwn(SERVED_THROUGH, service)
    ? (SERVED_THROUGH[service] ?? null)
    : null
}

/** An SNI entry no server policy uses, or a certificate group no virtual server uses: a
 * certificate pushed there is not served (W2b-a N3; M5 WP-4 F-6). */
export function unusedOption(
  service: string | null,
  option: ScopeOption | null | undefined,
): boolean {
  return servedThrough(service) !== null && option != null && option.used_by.length === 0
}

/** One FortiADC virtual server with the members of the certificate group it serves from. */
export interface VirtualServerChoice {
  name: string
  members: ScopeOption[]
  /** The group a push can create for its client SSL profile (M5 WP-4c, WP-4p), so for it and any
   * others with that profile (WP-4u; `used_by` names them), with a member for each
   * certificate it takes over from the group its client SSL profile uses now; empty when there is
   * nothing to create. */
  creates: ScopeOption[]
}

/** The virtual servers of a FortiADC read, by name, each with its group's members in the
 * device's order (M5 WP-4b S-1): `used_by` of a member names the servers using its group.
 * Groups no virtual server uses are not here; they can be entered by hand. */
export function virtualServers(options: readonly ScopeOption[]): VirtualServerChoice[] {
  const found = new Map<string, ScopeOption[]>()
  for (const option of options) {
    for (const name of option.used_by) {
      found.set(name, [...(found.get(name) ?? []), option])
    }
  }
  return [...found]
    .map(([name, all]) => ({
      name,
      members: all.filter((m) => replacedGroup(m) === null),
      creates: all.filter((m) => replacedGroup(m) !== null),
    }))
    .sort((a, b) => (a.name < b.name ? -1 : a.name > b.name ? 1 : 0))
}

/** A push there creates the certificate group (M5 WP-4b S-6): the group the client SSL profile uses
 * now, or null for a group that is on the device. */
export function replacedGroup(option: ScopeOption | null | undefined): string | null {
  return option?.details.replaced_group ?? null
}

/** Whether a certificate group of its own would free a virtual server from something: the one it
 * uses is built in, is shared by all VDOMs or serves other virtual servers too (M5 WP-4p O-1).
 * Those with the same client SSL profile get the new group with it, so they do not count
 * (M5 WP-4u U-3). */
export function gainsOwnGroup(choice: VirtualServerChoice | null | undefined): boolean {
  if (!choice || choice.creates.length === 0) return false
  const { members } = choice
  const together = new Set(choice.creates.flatMap((m) => m.used_by))
  return (
    // The list was cut before the group in use.
    members.length === 0 ||
    members.some(
      (m) =>
        m.unsupported === 'built_in' ||
        isGlobalGroup(m.scope) ||
        m.used_by.some((name) => name !== choice.name && !together.has(name)),
    )
  )
}

/** The members to choose from: those on the device, or those of the group a push will create for
 * the virtual server (M5 WP-4c T-1, WP-4p). */
export function offeredMembers(
  choice: VirtualServerChoice | null | undefined,
  create: boolean,
): ScopeOption[] {
  if (!choice) return []
  return create && choice.creates.length > 0 ? choice.creates : choice.members
}

/** A FortiADC certificate group created in `global` (M5 WP-4i): every VDOM shares it, so a push
 * changes the certificate of all of them at once. */
function isGlobalGroup(scope: BindingScope | null | undefined): boolean {
  return scope?.vdom === 'global'
}

export interface ServerName {
  name: string
  /** Null on a unit without virtual domains. */
  vdom: string | null
}

/** A virtual server as `used_by` names it: `<vdom>: <name>` with virtual domains, else the name
 * alone. */
export function serverName(text: string): ServerName {
  const at = text.indexOf(': ')
  return at < 0
    ? { name: text, vdom: null }
    : { name: text.slice(at + 2), vdom: text.slice(0, at) }
}

/** The same as the screens write it: "www-vs (vd1)", or the name alone. */
export function serverText(text: string): string {
  const { name, vdom } = serverName(text)
  return vdom === null ? name : `${name} (${vdom})`
}

/** A virtual server's part of a detail with one segment per name in `used_by`; null when the read
 * does not tell or had no room for it. */
export function serverDetail(
  server: string,
  option: ScopeOption,
  detail: 'addresses' | 'client_sni' | 'server_profiles',
): string | null {
  const own = option.details[detail]?.split(';')[option.used_by.indexOf(server)]
  return own && own !== '...' ? own : null
}

/** The client SSL profile between a virtual server and its group. When the group has several
 * and the read does not tell which is this server's (M5 WP-4j; a list that was cut, an older
 * read), all that can be it; those of a global group are written `<vdom>: <profile>`. */
export function profileOf(server: string, option: ScopeOption): string | null {
  const own = serverDetail(server, option, 'server_profiles')
  if (own !== null) return own
  const profiles = option.details.profile
  if (!profiles || !isGlobalGroup(option.scope)) return profiles ?? null
  const vdom = `${serverName(server).vdom}: `
  const near = profiles.split(', ').filter((name) => name.startsWith(vdom))
  return near.length > 0 ? near.map((name) => name.slice(vdom.length)).join(', ') : profiles
}

/** One step of the way from a virtual server to the certificate it serves, outermost first. */
export interface PlaceStep {
  kind: 'server' | 'profile' | 'group' | 'member' | 'pool' | 'serverProfile' | 'certificate'
  /** Null when the device did not tell. */
  name: string | null
  /** `create`: a push creates it; `add`: a push adds it (M5 WP-4k); `default`: the group's default
   * member. */
  note: 'create' | 'add' | 'default' | null
}

/** Where the picked member is on the device, for the form's tree. */
export function placeSteps(server: string, option: ScopeOption): PlaceStep[] {
  const added = option.details.added === 'enable'
  const steps: PlaceStep[] = [
    { kind: 'server', name: serverText(server), note: null },
    { kind: 'profile', name: profileOf(server, option), note: null },
    {
      kind: 'group',
      name: String(option.scope.group),
      note: replacedGroup(option) === null ? null : 'create',
    },
    {
      kind: 'member',
      name: String(option.scope.member),
      note: added ? 'add' : option.details.default ? 'default' : null,
    },
  ]
  // A member still to be added has no certificate in use.
  return added
    ? steps
    : [...steps, { kind: 'certificate', name: option.details.certificate ?? null, note: null }]
}

/** The member to pick with its virtual server: the only one, if it can be bound. With several
 * (SNI) the person says which. */
export function soleMember(members: readonly ScopeOption[]): ScopeOption | null {
  const [only] = members
  return members.length === 1 && only && only.unsupported === null ? only : null
}

/** Why no certificate of a virtual server's group can be replaced (the first member's code),
 * or null when at least one can or there is none. */
export function blockedReason(members: readonly ScopeOption[]): string | null {
  return members.some((m) => m.unsupported === null) ? null : (members[0]?.unsupported ?? null)
}

/** What the delete dialog offers for removing the certificate from the device (W2b-b):
 * `factory` (bind the device's own again), `removable`, `restore` (still used there, but what
 * was there before the push is put back first; M5 WP-4c), `takeBack` (still used there, in the
 * group member the push added, which goes; M5 WP-4k), `blocked` (still used), `unknown` (the
 * device has not been read), `none` (not offered). */
export type RemovalState =
  | 'factory'
  | 'removable'
  | 'restore'
  | 'takeBack'
  | 'blocked'
  | 'unknown'
  | 'none'

export function removalState(check: RemovalCheck | null | undefined): RemovalState {
  if (!check || check.mode === 'unsupported') return 'none'
  if (check.mode === 'factory') return 'factory'
  if (check.removable === null) return 'unknown'
  if (!check.removable) return 'blocked'
  if (check.mode === 'take_back') return 'takeBack'
  return check.mode === 'restore' ? 'restore' : 'removable'
}

/** The text (under `bindings.removal`) that tells what a removal does or why it is refused. */
export function removalNote(check: RemovalCheck | null | undefined): string | null {
  switch (removalState(check)) {
    case 'removable':
      return 'removable'
    case 'takeBack':
      // The push created the group too, and nothing else needs it (M5 WP-4p).
      return check?.restore_group ? 'takeBackGroup' : 'takeBack'
    case 'restore':
      if (check?.restore_empty) return 'restoreEmpty'
      return check?.restore_group ? 'restoreGroup' : 'restore'
    case 'unknown':
      if (check?.restore_empty) return 'unknownEmpty'
      return check?.restore_object ? 'unknownRestore' : 'unknown'
    case 'blocked':
      return check?.reason === 'previous_gone' && check.restore_group
        ? 'group_gone'
        : (check?.reason ?? 'still_bound')
    default:
      return null
  }
}

/** Who uses the binding's objects on the device, as last read (for the "still used" text). */
export function removalUsers(check: RemovalCheck | null | undefined): string[] {
  const users = (check?.objects ?? []).flatMap((o) => o.used_by)
  return [...new Set(users)]
}

export function targetGaps(target: Target, kind: { management_service: string | null } | null): TargetGap[] {
  const gaps: TargetGap[] = []
  if (target.locked_at) gaps.push('locked')
  if (!target.credential_set) gaps.push('credential')
  // A kind with a management API over TLS needs a pinned fingerprint (M4-Q16).
  if (kind?.management_service && target.tls_pins.length === 0) gaps.push('pins')
  return gaps
}
