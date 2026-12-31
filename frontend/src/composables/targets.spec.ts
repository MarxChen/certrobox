import { describe, expect, it } from 'vitest'

import type {
  InventoryRecord,
  ObjectSchema,
  RemovalCheck,
  ScopeOption,
  Target,
} from '@/api/targets'

import {
  adomOf,
  blockedReason,
  canRemoveFromDevice,
  clearValues,
  fieldProblem,
  initialValues,
  inventoryOptions,
  listsOtherAdoms,
  normalizeFingerprint,
  gainsOwnGroup,
  offeredMembers,
  pickedValues,
  pinExpiryWarning,
  pinRows,
  placeSteps,
  problems,
  profileOf,
  removalNote,
  removalState,
  removalUsers,
  replacedGroup,
  sameScope,
  schemaFields,
  scopeKey,
  servedThrough,
  serverName,
  serverText,
  serviceAvailable,
  shownParams,
  soleMember,
  targetGaps,
  toBody,
  unusedOption,
  vdomRows,
  virtualServers,
  withPin,
  withoutPin,
} from './targets'

// The formats the API publishes for Proxmox VE (GET /api/device-kinds).
const PARAMS: ObjectSchema = {
  additionalProperties: false,
  properties: {
    node: {
      pattern: '^[A-Za-z0-9]([A-Za-z0-9-]{0,61}[A-Za-z0-9])?$',
      title: 'Node',
      type: 'string',
    },
  },
  required: ['node'],
  type: 'object',
} as ObjectSchema

const CREDENTIAL: ObjectSchema = {
  properties: {
    token_id: {
      pattern: '^[A-Za-z0-9._-]{1,64}@[A-Za-z0-9._-]{1,32}![A-Za-z][A-Za-z0-9._-]{0,63}$',
      title: 'Token Id',
      type: 'string',
    },
    token_secret: {
      format: 'password',
      maxLength: 128,
      minLength: 8,
      title: 'Token Secret',
      type: 'string',
      writeOnly: true,
    },
  },
  required: ['token_id', 'token_secret'],
  type: 'object',
}

const MIXED: ObjectSchema = {
  properties: {
    vdom: { type: 'string', enum: ['root', 'dmz'] },
    port: { type: 'integer', minimum: 1, maximum: 65535 },
    reload: { type: 'boolean' },
    note: { type: 'string', maxLength: 4 },
  },
  required: ['vdom'],
}

function target(overrides: Partial<Target> = {}): Target {
  return {
    id: 'x',
    tenant_id: 't1',
    site_id: 's1',
    name: 'pve',
    kind: 'proxmox',
    host: 'pve.example',
    port: 8006,
    ip: null,
    params: { node: 'PVE249' },
    credential_set: true,
    credential_set_at: null,
    credential_public: {},
    tls_pins: ['a'.repeat(64)],
    tls_pin_info: [],
    ssh_host_key_set: false,
    locked_at: null,
    lock_code: null,
    lock_job_id: null,
    binding_count: 0,
    created_at: '',
    updated_at: '',
    ...overrides,
  }
}

describe('schemaFields', () => {
  it('reads names, types, required and secrets in schema order', () => {
    const fields = schemaFields(CREDENTIAL)
    expect(fields.map((f) => [f.name, f.type, f.required, f.secret])).toEqual([
      ['token_id', 'string', true, false],
      ['token_secret', 'string', true, true],
    ])
    expect(fields[1]?.minLength).toBe(8)
    expect(fields[1]?.maxLength).toBe(128)
  })

  it('maps enum to a select, integer and boolean', () => {
    const fields = schemaFields(MIXED)
    expect(fields.map((f) => f.type)).toEqual(['select', 'integer', 'boolean', 'string'])
    expect(fields[0]?.options).toEqual(['root', 'dmz'])
  })

  it('has no fields for a missing or empty schema', () => {
    expect(schemaFields(null)).toEqual([])
    expect(schemaFields({})).toEqual([])
  })

  it('ignores a pattern the browser cannot compile', () => {
    const [field] = schemaFields({ properties: { x: { type: 'string', pattern: '(' } } })
    expect(field?.pattern).toBeNull()
  })
})

describe('values and checks', () => {
  it('fills editable values from the target, never a secret', () => {
    const fields = schemaFields(CREDENTIAL)
    expect(initialValues(fields, { token_id: 'a@pve!b', token_secret: 'leak' })).toEqual({
      token_id: 'a@pve!b',
      token_secret: '',
    })
    expect(initialValues(schemaFields(MIXED))).toEqual({
      vdom: '',
      port: null,
      reload: false,
      note: '',
    })
  })

  it('starts with the default of the schema, never for a secret (M5 WP-2k)', () => {
    const fields = schemaFields({
      properties: {
        adoms: { type: 'string', default: 'root' },
        adom: { type: 'string', default: '' },
        token: { type: 'string', writeOnly: true, default: 'leak' },
      },
    })
    expect(initialValues(fields)).toEqual({ adoms: 'root', adom: '', token: '' })
    // A target saved before the default shows it; its own value wins.
    expect(initialValues(fields, {}).adoms).toBe('root')
    expect(initialValues(fields, { adoms: 'root,adom-a' }).adoms).toBe('root,adom-a')
    // Picking an option whose scope names the field replaces the default.
    const scope = schemaFields({ properties: { vdom: { type: 'string', default: 'root' } } })
    expect(pickedValues(scope, { vdom: 'vd1' })).toEqual({ vdom: 'vd1' })
  })

  it('shows only the parameters the kind still has (M5 WP-4c)', () => {
    expect(shownParams(PARAMS, { node: 'pve249' })).toEqual({ node: 'pve249' })
    expect(shownParams({ properties: {} }, { create_group: false })).toEqual({})
    // Before the kinds are loaded: what is stored.
    expect(shownParams(null, { node: 'pve249' })).toEqual({ node: 'pve249' })
  })

  it('checks required, pattern and length like the API', () => {
    const [node] = schemaFields(PARAMS)
    if (!node) throw new Error('no field')
    expect(fieldProblem(node, '')).toBe('required')
    expect(fieldProblem(node, 'PVE249')).toBeNull()
    expect(fieldProblem(node, ' PVE249 ')).toBeNull()
    expect(fieldProblem(node, 'bad node')).toBe('pattern')
    const [tokenId, secret] = schemaFields(CREDENTIAL)
    if (!tokenId || !secret) throw new Error('no field')
    expect(fieldProblem(tokenId, 'crx@pve!certrobox')).toBeNull()
    expect(fieldProblem(tokenId, 'crx@pve')).toBe('pattern')
    expect(fieldProblem(secret, 'short')).toBe('too_short')
    expect(fieldProblem(secret, 'x'.repeat(129))).toBe('too_long')
  })

  it('checks number ranges, and optional empty values pass', () => {
    const fields = schemaFields(MIXED)
    const values = { vdom: 'root', port: 70000, reload: false, note: '' }
    expect(problems(fields, values)).toEqual({ port: 'range' })
    expect(problems(fields, { ...values, port: null })).toEqual({})
    expect(problems(fields, { ...values, vdom: '' })).toEqual({ vdom: 'required', port: 'range' })
  })

  it('sends trimmed text, secrets as typed, and leaves empty optional fields out', () => {
    const fields = schemaFields(MIXED)
    expect(toBody(fields, { vdom: ' root ', port: null, reload: true, note: '' })).toEqual({
      vdom: 'root',
      reload: true,
    })
    const cred = schemaFields(CREDENTIAL)
    expect(toBody(cred, { token_id: ' a@pve!b ', token_secret: ' s3cret-x ' })).toEqual({
      token_id: 'a@pve!b',
      token_secret: ' s3cret-x ',
    })
  })

  it('blanks every value after sending', () => {
    const values = { token_id: 'a@pve!b', token_secret: 'secret-1', port: 1, flag: true }
    clearValues(values)
    expect(values).toEqual({ token_id: '', token_secret: '', port: null, flag: false })
  })
})

describe('pins', () => {
  const HEX = '31:4A:DA:C8:87:9C:37:16:2D:C0:A1:5B:ED:5F:98:44:14:C7:83:26:08:27:7C:4E:87:52:23:33:58:F9:06:A9'

  it('accepts the forms people copy', () => {
    const want = HEX.replaceAll(':', '').toLowerCase()
    expect(normalizeFingerprint(HEX)).toBe(want)
    expect(normalizeFingerprint(want.toUpperCase())).toBe(want)
    expect(normalizeFingerprint(` ${HEX.replaceAll(':', ' ')} `)).toBe(want)
    expect(normalizeFingerprint('31:4A')).toBeNull()
    expect(normalizeFingerprint('z'.repeat(64))).toBeNull()
  })

  it('adds without duplicates and keeps at most max, dropping the oldest', () => {
    expect(withPin(['a', 'b'], 'a', 10)).toEqual(['b', 'a'])
    expect(withPin(['a', 'b', 'c'], 'd', 3)).toEqual(['b', 'c', 'd'])
    expect(withoutPin(['a', 'b'], 'a')).toEqual(['b'])
  })
})

describe('pinRows (M5 WP-2c)', () => {
  const known = {
    fingerprint: 'b'.repeat(64),
    subject: 'CN=fwb.lab',
    issuer: 'CN=Lab CA',
    not_after: '2027-02-02T00:00:00Z',
    expiry_status: 'soon' as const,
    source: 'push' as const,
  }

  it('keeps the pin order and leaves unknown pins blank', () => {
    const rows = pinRows({ tls_pins: ['a'.repeat(64), 'b'.repeat(64)], tls_pin_info: [known] })
    expect(rows.map((r) => r.fingerprint)).toEqual(['a'.repeat(64), 'b'.repeat(64)])
    expect(rows[0]).toEqual({
      fingerprint: 'a'.repeat(64),
      subject: null,
      issuer: null,
      not_after: null,
      expiry_status: null,
      source: null,
    })
    expect(rows[1]).toEqual(known)
  })

  it('ignores information for fingerprints that are not pinned', () => {
    expect(pinRows({ tls_pins: [], tls_pin_info: [known] })).toEqual([])
  })

  it('badges only dates that need attention', () => {
    expect(pinExpiryWarning(known)).toBe('soon')
    expect(pinExpiryWarning({ ...known, expiry_status: 'expired' })).toBe('expired')
    expect(pinExpiryWarning({ ...known, expiry_status: 'urgent' })).toBe('urgent')
    expect(pinExpiryWarning({ ...known, expiry_status: 'valid' })).toBeNull()
    expect(pinExpiryWarning({ ...known, expiry_status: null })).toBeNull()
  })
})

describe('targetGaps', () => {
  const pve = { management_service: 'management' }

  it('is empty for a ready target', () => {
    expect(targetGaps(target(), pve)).toEqual([])
  })

  it('lists the lock, a missing credential and missing pins in that order', () => {
    expect(
      targetGaps(
        target({ locked_at: '2026-12-08T00:00:00Z', credential_set: false, tls_pins: [] }),
        pve,
      ),
    ).toEqual(['locked', 'credential', 'pins'])
  })

  it('needs no pins for a kind without a management API', () => {
    expect(targetGaps(target({ tls_pins: [] }), { management_service: null })).toEqual([])
  })
})

describe('M5 WP-1 serviceAvailable', () => {
  const kind = { scopes: { sslvpn: { properties: { vdom: { type: 'string' } } } } }

  it('offers a service without a scope once per target', () => {
    expect(serviceAvailable(kind, 'management', [])).toBe(true)
    expect(serviceAvailable(kind, 'management', ['management'])).toBe(false)
  })

  it('always offers a service with a scope (one binding per scope)', () => {
    expect(serviceAvailable(kind, 'sslvpn', ['sslvpn', 'sslvpn'])).toBe(true)
  })

  it('treats an unknown kind as having no scopes', () => {
    expect(serviceAvailable(null, 'sslvpn', ['sslvpn'])).toBe(false)
  })
})

describe('WP-7 canRemoveFromDevice', () => {
  const pve = { removable_services: ['management'] }
  const both = { manage: true, push: true }

  it('offers removal for a service with a factory default, to someone who may manage and push', () => {
    expect(canRemoveFromDevice(pve, 'management', both)).toBe(true)
  })

  it('needs both target.manage and push.execute', () => {
    expect(canRemoveFromDevice(pve, 'management', { manage: true, push: false })).toBe(false)
    expect(canRemoveFromDevice(pve, 'management', { manage: false, push: true })).toBe(false)
  })

  it('does not offer it for other services or an unknown kind', () => {
    expect(canRemoveFromDevice(pve, 'web', both)).toBe(false)
    expect(canRemoveFromDevice(null, 'management', both)).toBe(false)
  })
})

describe('M5 WP-2b what the device offers', () => {
  const policy: ScopeOption = {
    scope: { policy: 'policy_161' },
    details: { certificate: 'crx-a', sni: 'SNI_A' },
    used_by: [],
    unsupported: null,
  }
  const usedSni: ScopeOption = {
    scope: { sni: 'SNI_A', domain: 'a.lab.example' },
    details: { certificate: 'crx-b' },
    used_by: ['policy_161'],
    unsupported: null,
  }
  const idleSni: ScopeOption = { ...usedSni, scope: { sni: 'SNI_B', domain: 'b' }, used_by: [] }
  const inventory: InventoryRecord = {
    scopes: { server_policy: [policy], sni: [usedSni, idleSni] },
    objects: [],
    truncated: false,
  }

  it('compares scopes by keys and values, in any order', () => {
    expect(sameScope({ sni: 'A', domain: 'a' }, { domain: 'a', sni: 'A' })).toBe(true)
    expect(sameScope({ sni: 'A' }, { sni: 'A', domain: 'a' })).toBe(false)
    expect(sameScope({ sni: 'A', domain: 'a' }, { sni: 'A', domain: 'b' })).toBe(false)
    expect(sameScope({ port: 1 }, { port: '1' })).toBe(false)
  })

  it('gives a stable key whatever the order of the keys', () => {
    expect(scopeKey({ sni: 'A', domain: 'a' })).toBe(scopeKey({ domain: 'a', sni: 'A' }))
    expect(scopeKey({ sni: 'A', domain: 'a' })).not.toBe(scopeKey({ sni: 'A', domain: 'b' }))
  })

  it('lists the read options of a service, empty when never read', () => {
    expect(inventoryOptions(inventory, 'sni')).toEqual([usedSni, idleSni])
    expect(inventoryOptions(inventory, 'management')).toEqual([])
    expect(inventoryOptions(null, 'sni')).toEqual([])
    expect(inventoryOptions(inventory, null)).toEqual([])
  })

  it('warns only about a place that nothing on the device uses', () => {
    expect(unusedOption('sni', idleSni)).toBe(true)
    expect(unusedOption('sni', usedSni)).toBe(false)
    expect(unusedOption('server_policy', policy)).toBe(false)
    expect(unusedOption('sni', null)).toBe(false)
    expect(unusedOption(null, idleSni)).toBe(false)
  })

  it('warns about a FortiADC certificate group no virtual server uses (M5 WP-4)', () => {
    const idle: ScopeOption = {
      scope: { group: 'crx-lab-group', member: 1, vdom: 'root' },
      details: { certificate: 'Factory' },
      used_by: [],
      unsupported: null,
    }
    expect(unusedOption('cert_group', idle)).toBe(true)
    expect(unusedOption('cert_group', { ...idle, used_by: ['crx-lab-vs'] })).toBe(false)
    expect(servedThrough('cert_group')?.unused).toBe('unusedGroup')
    expect(servedThrough('sslvpn')).toBeNull()
    expect(servedThrough('constructor')).toBeNull()
  })

  describe('FortiADC virtual servers (M5 WP-4b)', () => {
    const member = (
      group: string,
      number: number,
      used_by: string[],
      unsupported: string | null = null,
    ): ScopeOption => ({
      scope: { group, member: number, vdom: 'root' },
      details: { certificate: `${group}-${number}` },
      used_by,
      unsupported,
    })
    const builtIn = member('LOCAL_CERT_GROUP', 1, ['vs-default'], 'built_in')
    const www = member('sites', 1, ['vs-b', 'vs-a'])
    const api = member('sites', 2, ['vs-b', 'vs-a'])
    const idle = member('idle', 1, [])

    it('lists each virtual server with the members of its group', () => {
      const servers = virtualServers([builtIn, www, api, idle])
      expect(servers.map((s) => s.name)).toEqual(['vs-a', 'vs-b', 'vs-default'])
      // Two servers sharing a group lead to the same members, so to the same binding.
      expect(servers[0]?.members).toEqual([www, api])
      expect(servers[1]?.members).toEqual([www, api])
      expect(virtualServers([idle])).toEqual([])
    })

    it('picks the only certificate by itself, never one of several or one not supported', () => {
      expect(soleMember([www])).toBe(www)
      expect(soleMember([www, api])).toBeNull()
      expect(soleMember([builtIn])).toBeNull()
      expect(soleMember([])).toBeNull()
    })

    it('tells why nothing can be replaced only when no member can', () => {
      expect(blockedReason([builtIn])).toBe('built_in')
      expect(blockedReason([member('x', 1, ['v'], 'ocsp_stapling'), www])).toBeNull()
      expect(blockedReason([])).toBeNull()
    })

    it('offers the group a push can create instead of the one in use (M5 WP-4c)', () => {
      const shared = member('LOCAL_CERT_GROUP', 1, ['vs-default', 'vs-own'], 'built_in')
      const base = member('crx-own_certgrp', 1, ['vs-own'])
      const created: ScopeOption = {
        ...base,
        details: { certificate: 'Factory', profile: 'own', replaced_group: 'LOCAL_CERT_GROUP' },
      }
      const servers = virtualServers([created, shared, www])
      expect(servers.map((s) => s.members)).toEqual([[www], [www], [shared], [shared]])
      expect(servers.map((s) => s.creates)).toEqual([[], [], [], [created]])
      expect(servers.map(gainsOwnGroup)).toEqual([false, false, false, true])
      const [, own, onBuiltIn, onOwn] = servers
      expect(blockedReason(offeredMembers(onOwn, false))).toBe('built_in')
      expect(soleMember(offeredMembers(onOwn, true))).toBe(created)
      // Nothing to create: the switch changes nothing.
      expect(offeredMembers(onBuiltIn, true)).toEqual([shared])
      expect(offeredMembers(own, true)).toEqual([www])
      expect(offeredMembers(undefined, true)).toEqual([])
      expect(replacedGroup(created)).toBe('LOCAL_CERT_GROUP')
      expect(replacedGroup(shared)).toBeNull()
      expect(replacedGroup(null)).toBeNull()
    })

    it('knows whom a group of its own would free from others (M5 WP-4p)', () => {
      const create = (number: number): ScopeOption => ({
        ...member('crx-own_certgrp', number, ['vs']),
        details: { replaced_group: 'sites' },
      })
      const creates = [create(1), create(2)]
      const choice = (...members: ScopeOption[]) => ({ name: 'vs', members, creates })
      const alone = member('sites', 1, ['vs'])
      const everywhere = { ...alone, scope: { ...alone.scope, vdom: 'global' } }
      // The group already is the server's own.
      expect(gainsOwnGroup(choice(alone))).toBe(false)
      expect(gainsOwnGroup(choice(www))).toBe(true)
      expect(gainsOwnGroup(choice(everywhere))).toBe(true)
      expect(gainsOwnGroup(choice(builtIn))).toBe(true)
      // M5 WP-4u: those with the same client SSL profile get the new group too, so it only makes
      // a difference to others.
      const both = [{ ...create(1), used_by: ['vs', 'vs-b'] }]
      const withProfile = member('own', 1, ['vs', 'vs-b'])
      const withOthers = member('own', 1, ['vs', 'vs-b', 'vs-c'])
      expect(gainsOwnGroup({ ...choice(withProfile), creates: both })).toBe(false)
      expect(gainsOwnGroup({ ...choice(withOthers), creates: both })).toBe(true)
      expect(gainsOwnGroup({ ...choice(builtIn), creates: both })).toBe(true)
      // The list was cut before the group in use; nothing to create; nothing picked.
      expect(gainsOwnGroup(choice())).toBe(true)
      expect(gainsOwnGroup({ ...choice(www), creates: [] })).toBe(false)
      expect(gainsOwnGroup(null)).toBe(false)
      expect(offeredMembers(choice(www), true)).toEqual(creates)
      expect(offeredMembers(choice(www), false)).toEqual([www])
    })

    it('shows the way from the virtual server down to the certificate', () => {
      const option: ScopeOption = {
        ...www,
        details: { certificate: 'www-2026', default: 'enable', profile: 'own' },
      }
      expect(placeSteps('vs-a', option)).toEqual([
        { kind: 'server', name: 'vs-a', note: null },
        { kind: 'profile', name: 'own', note: null },
        { kind: 'group', name: 'sites', note: null },
        { kind: 'member', name: '1', note: 'default' },
        { kind: 'certificate', name: 'www-2026', note: null },
      ])
      // A read stored before the profile was reported, and a group still to be created.
      const bare = placeSteps('vs-a', { ...www, details: { replaced_group: 'LOCAL_CERT_GROUP' } })
      expect(bare.map((s) => s.name)).toEqual(['vs-a', null, 'sites', '1', null])
      expect(bare.map((s) => s.note)).toEqual([null, null, 'create', null, null])
    })

    it('writes a virtual server with its VDOM behind it (M5 WP-4j)', () => {
      expect(serverName('vd1: vs')).toEqual({ name: 'vs', vdom: 'vd1' })
      expect(serverText('vd1: vs')).toBe('vs (vd1)')
      expect(serverName('vs')).toEqual({ name: 'vs', vdom: null })
      expect(serverText('vs')).toBe('vs')
    })

    it('leads the virtual servers of every VDOM to one global group (M5 WP-4i)', () => {
      const shared: ScopeOption = {
        scope: { group: 'sites', member: 1, vdom: 'global' },
        details: { certificate: 'www-2026', profile: 'root: own, vd1: own, vd1: own-2' },
        used_by: ['root: vs', 'vd1: vs'],
        unsupported: null,
      }
      const servers = virtualServers([shared])
      expect(servers.map((s) => [s.name, soleMember(s.members)])).toEqual([
        ['root: vs', shared],
        ['vd1: vs', shared],
      ])
      const steps = placeSteps('vd1: vs', shared)
      expect(steps[0]).toEqual({ kind: 'server', name: 'vs (vd1)', note: null })
      expect(steps[1]).toEqual({ kind: 'profile', name: 'own, own-2', note: null })
      expect(steps[2]).toEqual({ kind: 'group', name: 'sites', note: null })
      expect(placeSteps('root: vs', shared)[1]?.name).toBe('own')
      // The list was cut before this VDOM's.
      expect(placeSteps('vd2: vs', shared)[1]?.name).toBe(shared.details.profile)
    })

    it('knows the profile of each virtual server when the read tells it (M5 WP-4j)', () => {
      const several = {
        ...www,
        details: { profile: 'p, q', server_profiles: 'q;p' },
      }
      expect(profileOf('vs-b', several)).toBe('q')
      expect(profileOf('vs-a', several)).toBe('p')
      // Not told for this one: all that can be it.
      expect(profileOf('vs-a', { ...several, details: { profile: 'p, q' } })).toBe('p, q')
      expect(
        profileOf('vs-a', { ...several, details: { profile: 'p, q', server_profiles: 'q;...' } }),
      ).toBe('p, q')
    })
  })

  const check = (over: Partial<RemovalCheck>): RemovalCheck => ({
    mode: 'unused',
    read_at: '2026-12-18T02:00:00Z',
    removable: true,
    reason: null,
    restore_object: null,
    restore_group: null,
    scope_found: true,
    objects: [],
    ...over,
  })

  it('maps the removal check to what the delete dialog offers', () => {
    expect(removalState(null)).toBe('none')
    expect(removalState(check({ mode: 'unsupported' }))).toBe('none')
    expect(removalState(check({ mode: 'factory' }))).toBe('factory')
    expect(removalState(check({ removable: null, read_at: null }))).toBe('unknown')
    expect(removalState(check({}))).toBe('removable')
    expect(removalState(check({ removable: false, reason: 'still_used' }))).toBe('blocked')
  })

  it('tells what a removal puts back first (M5 WP-4c)', () => {
    const before = { restore_object: 'Fortiadc_ssl' }
    const restore = check({ mode: 'restore', ...before })
    expect(removalState(restore)).toBe('restore')
    expect(removalNote(restore)).toBe('restore')
    expect(removalNote({ ...restore, restore_group: 'LOCAL_CERT_GROUP' })).toBe('restoreGroup')
    const gone = check({ mode: 'restore', removable: false, reason: 'previous_gone', ...before })
    expect(removalState(gone)).toBe('blocked')
    expect(removalNote(gone)).toBe('previous_gone')
    const shared = check({ mode: 'restore', removable: false, reason: 'group_shared', ...before })
    expect(removalNote(shared)).toBe('group_shared')
    // Not read yet; already taken off by hand; services without it.
    // Only the group member the push added goes (M5 WP-4k).
    const added = check({ mode: 'take_back' })
    expect([removalState(added), removalNote(added)]).toEqual(['takeBack', 'takeBack'])
    // The group too, or what it replaced is gone (M5 WP-4p).
    const group = { restore_group: 'sites' }
    expect(removalNote({ ...added, ...group })).toBe('takeBackGroup')
    expect(removalNote({ ...gone, ...group })).toBe('group_gone')
    expect(removalNote(check({ removable: null, ...before }))).toBe('unknownRestore')
    // Nothing was there before the push (M5 WP-4n).
    const empty = { restore_empty: true }
    expect(removalNote(check({ mode: 'restore', ...empty }))).toBe('restoreEmpty')
    expect(removalNote(check({ removable: null, ...empty }))).toBe('unknownEmpty')
    expect(removalNote(check(empty))).toBe('removable')
    expect(removalNote(check(before))).toBe('removable')
    expect(removalNote(check({ removable: null }))).toBe('unknown')
    expect(removalNote(check({ removable: false, reason: 'still_bound' }))).toBe('still_bound')
    expect(removalNote(check({ mode: 'factory' }))).toBeNull()
    expect(removalNote(null)).toBeNull()
  })

  it('names each user of the objects once', () => {
    const objects = [
      { name: 'crx-1', present: true, references: 2, used_by: ['policy_161', 'SNI_A / a'] },
      { name: 'crx-ca-1', present: true, references: 1, used_by: ['policy_161'] },
    ]
    expect(removalUsers(check({ objects }))).toEqual(['policy_161', 'SNI_A / a'])
    expect(removalUsers(null)).toEqual([])
  })
})

describe('M5 WP-3 FortiGate VDOM rows', () => {
  const option = (vdom: string, certificate: string, unsupported: string | null = null) => ({
    scope: { vdom },
    details: { certificate },
    used_by: [],
    unsupported,
  })

  it('puts the SSL VPN and authentication settings of a VDOM on one row', () => {
    const rootVpn = option('root', 'Fortinet_Factory')
    const custVpn = option('cust', 'Fortinet_Factory', 'sslvpn_unavailable')
    const rootAuth = option('root', 'crx-a')
    const custAuth = option('cust', 'crx-b')
    const inventory: InventoryRecord = {
      scopes: { sslvpn: [rootVpn, custVpn], auth: [rootAuth, custAuth] },
      objects: [],
      truncated: false,
    }
    expect(vdomRows(inventory)).toEqual([
      { vdom: 'root', sslvpn: rootVpn, auth: rootAuth },
      { vdom: 'cust', sslvpn: custVpn, auth: custAuth },
    ])
  })

  it('leaves a side empty when only one service was read there', () => {
    const custAuth = option('cust', 'crx-b')
    const inventory: InventoryRecord = {
      scopes: { auth: [custAuth] },
      objects: [],
      truncated: false,
    }
    expect(vdomRows(inventory)).toEqual([{ vdom: 'cust', sslvpn: null, auth: custAuth }])
    expect(vdomRows(null)).toEqual([])
  })
})

describe('M5 WP-2i FortiWeb ADOM', () => {
  // The server policy scope as GET /api/device-kinds publishes it: `adom` after the policy.
  const fields = schemaFields({
    additionalProperties: false,
    properties: {
      policy: { title: 'Policy', type: 'string' },
      adom: { default: '', maxLength: 31, title: 'Adom', type: 'string' },
    },
    required: ['policy'],
    type: 'object',
  } as ObjectSchema)

  it('lists the ADOM after the policy, as optional', () => {
    expect(fields.map((f) => [f.name, f.required])).toEqual([
      ['policy', true],
      ['adom', false],
    ])
  })

  it('fills a picked option from empty fields, so a root option clears the ADOM', () => {
    expect(pickedValues(fields, { policy: 'p1', adom: 'adom-a' })).toEqual({
      policy: 'p1',
      adom: 'adom-a',
    })
    expect(pickedValues(fields, { policy: 'p1' })).toEqual({ policy: 'p1', adom: '' })
    // Only the form's fields.
    expect(pickedValues(fields, { policy: 'p1', other: 'x' })).toEqual({ policy: 'p1', adom: '' })
  })

  it('tells whether the target lists an ADOM besides root (M5 WP-2j)', () => {
    expect(listsOtherAdoms(undefined)).toBe(false)
    expect(listsOtherAdoms('')).toBe(false)
    expect(listsOtherAdoms('root')).toBe(false)
    expect(listsOtherAdoms('root,adom-a')).toBe(true)
  })

  it('names root for an option without an ADOM', () => {
    expect(adomOf({ policy: 'p1' })).toBe('root')
    expect(adomOf({ policy: 'p1', adom: 'adom-a' })).toBe('adom-a')
  })

  it('tells options of the same policy in two ADOMs apart', () => {
    expect(scopeKey({ policy: 'p1' })).not.toBe(scopeKey({ policy: 'p1', adom: 'adom-a' }))
    expect(sameScope({ adom: 'adom-a', policy: 'p1' }, { policy: 'p1', adom: 'adom-a' })).toBe(true)
  })
})
