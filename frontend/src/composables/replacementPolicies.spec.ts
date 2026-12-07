import { describe, expect, it } from 'vitest'

import { ApiError } from '@/api/client'
import type { ReplacementPolicy } from '@/api/replacementPolicies'

import {
  certFieldError,
  createBody,
  emptyForm,
  formFrom,
  formReady,
  pemItems,
  updateBody,
} from './replacementPolicies'

const A = '-----BEGIN CERTIFICATE-----\nQUFB\n-----END CERTIFICATE-----'
const B = '-----BEGIN CERTIFICATE-----\nQkJC\n-----END CERTIFICATE-----'
const KEY = '-----BEGIN PRIVATE KEY-----\nS0VZ\n-----END PRIVATE KEY-----'

describe('replacement policy form', () => {
  it('one item per PEM block, text around them ignored', () => {
    expect(pemItems('')).toEqual([])
    expect(pemItems(`subject=CN=A\n${A}\n\nnotes\n${B}\n`)).toEqual([btoa(A), btoa(B)])
    // A key is sent too: the API refuses it and names its position.
    expect(pemItems(`${A}\n${KEY}`)).toEqual([btoa(A), btoa(KEY)])
    // Not PEM at all: sent as it is, so the API can say why.
    expect(pemItems(' garbage ')).toEqual([btoa('garbage')])
  })

  it('create: empty chain and date are not checks; the platform is no tenant', () => {
    const form = { ...emptyForm(), name: ' TWCA ', new_intermediates: A }
    expect(formReady(form)).toBe(true)
    expect(createBody(form, null)).toEqual({
      tenant_id: null,
      name: 'TWCA',
      description: null,
      enabled: true,
      new_intermediates: [btoa(A)],
      old_intermediates: [],
      expected_chain: null,
      issued_after: null,
    })
    expect(formReady({ ...form, new_intermediates: '' })).toBe(false)
    expect(formReady({ ...form, name: '  ' })).toBe(false)
  })

  it('update: an emptied chain and date remove those checks', () => {
    const policy: ReplacementPolicy = {
      id: 'p1',
      tenant_id: 't1',
      name: 'TWCA',
      description: 'x',
      enabled: false,
      new_intermediates: [{ sha256: 'a', subject: 'CN=A', issuer: 'CN=R', not_before: '', not_after: '', pem: A }],
      old_intermediates: [],
      expected_chain: [{ sha256: 'b', subject: 'CN=B', issuer: 'CN=R', not_before: '', not_after: '', pem: B }],
      issued_after: '2026-11-06T00:00:00Z',
      created_by: null,
      created_at: '',
      updated_at: '',
    }
    const form = formFrom(policy)
    expect(form.expected_chain).toBe(B)
    expect(form.issued_after).toBe(Date.parse('2026-11-06T00:00:00Z'))
    expect(updateBody(form)).toMatchObject({
      expected_chain: [btoa(B)],
      issued_after: '2026-11-06T00:00:00.000Z',
    })
    const cleared = updateBody({ ...form, expected_chain: '', issued_after: null })
    expect(cleared.expected_chain).toEqual([])
    expect(cleared.clear_issued_after).toBe(true)
    expect('issued_after' in cleared).toBe(false)
  })

  it('the refused certificate comes back with its field and position', () => {
    const e = new ApiError(422, 'policy_certificate_not_ca', [], {
      code: 'policy_certificate_not_ca',
      field: 'old_intermediates',
      index: 1,
    })
    expect(certFieldError(e)).toEqual({
      field: 'old_intermediates',
      index: 1,
      code: 'policy_certificate_not_ca',
    })
    expect(certFieldError(new ApiError(409, 'policy_name_taken'))).toBeNull()
    expect(certFieldError(new Error('x'))).toBeNull()
  })
})
