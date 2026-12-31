import { describe, expect, it } from 'vitest'

import { OUTCOMES } from '@/api/pushJobs'
import type { Binding } from '@/api/targets'
import { STATUS_LEVELS } from '@/components/status'

import {
  OUTCOME_LEVEL,
  bindingState,
  canRetryAcceptingNoRollback,
  confirmedBySetting,
  deletedObjects,
  deviceCertificate,
  isActive,
  jobLevel,
  outcomeKey,
  seconds,
  serversWithoutIt,
  warnedServers,
  warnings,
} from './pushJobs'

function binding(overrides: Partial<Binding> = {}): Binding {
  return {
    id: 'b1',
    tenant_id: 't1',
    target_id: 'tg1',
    target_name: 'pve',
    target_kind: 'proxmox',
    site_id: 's1',
    service: 'management',
    scope: {},
    certificate_id: 'c1',
    certificate_name: 'www',
    confirm: null,
    current_version_id: null,
    observed_fingerprint: null,
    observed_at: null,
    check_address: null,
    check_state: 'not_set',
    check_result: null,
    checked_at: null,
    agent_id: null,
    created_at: '',
    updated_at: '',
    ...overrides,
  }
}

describe('M4-Q06 outcome levels', () => {
  it('maps every outcome to a DS level', () => {
    for (const outcome of OUTCOMES) {
      expect(STATUS_LEVELS, outcome).toContain(OUTCOME_LEVEL[outcome])
    }
  })

  it('rolled back is pink (expired), failures red, unconfirmed orange, success green', () => {
    expect(OUTCOME_LEVEL.rolled_back).toBe('expired')
    expect(OUTCOME_LEVEL.rollback_failed).toBe('critical')
    expect(OUTCOME_LEVEL.failed_unchanged).toBe('critical')
    expect(OUTCOME_LEVEL.failed_not_rolled_back).toBe('critical')
    expect(OUTCOME_LEVEL.unconfirmed).toBe('urgent')
    expect(OUTCOME_LEVEL.written_unconfirmed).toBe('urgent')
    expect(OUTCOME_LEVEL.success).toBe('valid')
    expect(OUTCOME_LEVEL.success_unverified_before).toBe('valid')
    expect(OUTCOME_LEVEL.already_current).toBe('valid')
  })

  it('a job is running until it is done', () => {
    expect(jobLevel({ status: 'queued', outcome: null })).toBe('running')
    expect(jobLevel({ status: 'running', outcome: null })).toBe('running')
    expect(jobLevel({ status: 'done', outcome: 'rolled_back' })).toBe('expired')
    expect(jobLevel({ status: 'done', outcome: null })).toBe('unknown')
  })

  it('M5 WP-3b: a write the device settings confirm is green with its own text', () => {
    const verified = { status: 'done', outcome: 'written_unconfirmed', code: 'binding_verified' } as const
    expect(confirmedBySetting(verified)).toBe(true)
    expect(jobLevel(verified)).toBe('valid')
    expect(outcomeKey(verified)).toBe('written_verified')

    const plain = { status: 'done', outcome: 'written_unconfirmed', code: null } as const
    expect(confirmedBySetting(plain)).toBe(false)
    expect(jobLevel(plain)).toBe('urgent')
    expect(outcomeKey(plain)).toBe('written_unconfirmed')

    // The code means nothing on another outcome, or before the job ends.
    expect(confirmedBySetting({ ...verified, outcome: 'unconfirmed' })).toBe(false)
    expect(outcomeKey({ ...verified, status: 'running' })).toBeNull()
  })
})

describe('W4-g polling and retry hint', () => {
  it('polls only queued or running jobs', () => {
    expect(isActive(null)).toBe(false)
    expect(isActive({ status: 'queued' })).toBe(true)
    expect(isActive({ status: 'running' })).toBe(true)
    expect(isActive({ status: 'done' })).toBe(false)
  })

  it('offers "accept no rollback" only after that refusal, once', () => {
    const refused = { outcome: 'rejected', code: 'rollback_unavailable', accept_no_rollback: false } as const
    expect(canRetryAcceptingNoRollback(refused)).toBe(true)
    expect(canRetryAcceptingNoRollback({ ...refused, accept_no_rollback: true })).toBe(false)
    expect(canRetryAcceptingNoRollback({ ...refused, code: 'target_locked' })).toBe(false)
    expect(canRetryAcceptingNoRollback({ ...refused, outcome: 'success' })).toBe(false)
  })
})

describe('helpers', () => {
  it('measures a step', () => {
    expect(seconds('2026-12-08T00:00:00Z', '2026-12-08T00:00:01.250Z')).toBe(1.3)
    expect(seconds(null, '2026-12-08T00:00:00Z')).toBeNull()
    expect(seconds('2026-12-08T00:00:01Z', '2026-12-08T00:00:00Z')).toBeNull()
  })

  it('reads warnings from a result', () => {
    expect(warnings({ warnings: ['chain_incomplete', 3] })).toEqual(['chain_incomplete'])
    expect(warnings(null)).toEqual([])
    expect(warnings({})).toEqual([])
  })

  it('names the virtual servers without the new certificate (M5 WP-4m)', () => {
    const seen = (server: string, before: string | null, after: string | null) => ({
      server,
      gone: false,
      precheck: before && { verdict: before },
      postcheck: after && { verdict: after },
    })
    const result = {
      servers: [
        seen('root: ok', 'mismatch', 'match'),
        seen('root: stuck', 'mismatch', 'mismatch'),
        seen('vd1: lost', 'mismatch', 'unreachable'),
        seen('vd1: silent', 'unreachable', 'unreachable'),
        { ...seen('vd1: left', null, null), gone: true },
      ],
    }
    const push = { job_type: 'push', result } as const
    expect(serversWithoutIt(push)).toEqual(['root: stuck', 'vd1: lost'])
    expect(warnedServers(push, 'confirm_server_unreachable')).toEqual(['vd1: silent'])
    expect(warnedServers(push, 'confirm_server_gone')).toEqual(['vd1: left'])
    expect(warnedServers(push, 'chain_incomplete')).toEqual([])
    // M5 WP-4u: the same servers, now that the SSL Check no longer decides.
    expect(warnedServers(push, 'shared_check_failed')).toEqual(['root: stuck', 'vd1: lost'])
    // Already current: nothing was checked after.
    const current = { servers: [seen('a', 'match', null), seen('b', 'unreachable', null)] }
    expect(warnedServers({ ...push, result: current }, 'confirm_server_unreachable')).toEqual(['b'])
    // A removal: only what is presented in the end counts.
    const removal = { job_type: 'remove', result } as const
    expect(warnedServers(removal, 'confirm_server_unreachable')).toEqual(['vd1: lost', 'vd1: silent'])
    expect(serversWithoutIt({ job_type: 'push', result: null })).toEqual([])
    expect(OUTCOME_LEVEL.partly_confirmed).toBe('urgent')
  })

  it('reads the deleted objects from a result (M5 WP-3c)', () => {
    expect(deletedObjects({ deleted: ['wp5-aia-20270202', 7] })).toEqual(['wp5-aia-20270202'])
    expect(deletedObjects({ deleted: [] })).toEqual([])
    expect(deletedObjects(null)).toEqual([])
    expect(deletedObjects({ deleted: 'x' })).toEqual([])
  })
})

describe('certificate read from the device (M5 WP-4t)', () => {
  it('lists the values this kind of device gives, before and after', () => {
    const result = {
      previous: { object_name: 'old', fingerprint: 'aa', details: { port: 443 } },
      current: {
        object_name: 'new',
        fingerprint: null,
        details: { serial: '0A', sha1: 'bb', public_key: 'sha256//x' },
      },
    }
    expect(deviceCertificate(result, 'previous')).toEqual({
      name: 'old',
      values: [{ key: 'sha256', value: 'aa' }],
    })
    expect(deviceCertificate(result, 'current')).toEqual({
      name: 'new',
      values: [
        { key: 'serial', value: '0A' },
        { key: 'sha1', value: 'bb' },
        { key: 'public_key', value: 'sha256//x' },
      ],
    })
  })

  it('is absent when nothing was read, and nameless when the service used none', () => {
    expect(deviceCertificate(null, 'current')).toBeNull()
    expect(deviceCertificate({ previous: null }, 'previous')).toBeNull()
    expect(deviceCertificate({ previous: { object_name: null } }, 'previous')).toEqual({
      name: null,
      values: [],
    })
  })
})

describe('binding version state', () => {
  it('tells current, older and not pushed bindings apart', () => {
    expect(bindingState(binding(), 'v2')).toBe('not_pushed')
    expect(bindingState(binding({ current_version_id: 'v2' }), 'v2')).toBe('current')
    expect(bindingState(binding({ current_version_id: 'v1' }), 'v2')).toBe('older')
  })
})
