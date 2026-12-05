import { afterEach, describe, expect, it } from 'vitest'

import type { DownloadOptions } from '@/api/certificates'
import { ApiError } from '@/api/client'

import {
  REAUTH_MARGIN_SECONDS,
  charCount,
  clearSecrets,
  completionFailure,
  completionSummary,
  downloadProblems,
  emptyDownloadForm,
  isKeyFormat,
  isReauthRequired,
  keyDownloadBody,
  reauthClock,
  reauthFresh,
  reauthMethod,
  reauthProof,
  type DownloadContext,
  type DownloadForm,
} from './certificateDownload'

const OPTIONS: DownloadOptions = {
  private_key_download_enabled: true,
  pfx_password_min_length: 12,
  pfx_password_max_length: 128,
  pfx_algorithms: ['aes256', '3des'],
  reason_max_length: 10,
  reauth_max_age_minutes: 5,
}

function ctx(changes: Partial<DownloadContext> = {}): DownloadContext {
  return { options: OPTIONS, chainLength: 1, reauth: null, ...changes }
}

function form(changes: Partial<DownloadForm> = {}): DownloadForm {
  return { ...emptyDownloadForm(), ...changes }
}

describe('formats', () => {
  it('tells key formats from public ones', () => {
    expect(['key', 'bundle', 'pfx'].every((f) => isKeyFormat(f as 'key'))).toBe(true)
    expect(['fullchain', 'cert', 'chain', 'der'].some((f) => isKeyFormat(f as 'cert'))).toBe(false)
  })

  it('starts on fullchain with AES-256', () => {
    expect(emptyDownloadForm()).toMatchObject({ format: 'fullchain', pfxAlgorithm: 'aes256' })
  })
})

describe('re-verification', () => {
  afterEach(() => reauthClock.clear())

  it('uses TOTP when enabled, else the password of a local account, else asks to set up TOTP', () => {
    expect(reauthMethod({ totp_enabled: true, account_type: 'external' })).toBe('totp')
    expect(reauthMethod({ totp_enabled: true, account_type: 'local' })).toBe('totp')
    expect(reauthMethod({ totp_enabled: false, account_type: 'local' })).toBe('password')
    expect(reauthMethod({ totp_enabled: false, account_type: 'external' })).toBe('enroll')
  })

  it('counts a re-verification of this tab until shortly before the server window ends', () => {
    const at = 1_000_000
    const edge = 5 * 60_000 - REAUTH_MARGIN_SECONDS * 1000
    expect(reauthFresh(null, at, 5)).toBe(false)
    expect(reauthFresh(at, at, 5)).toBe(true)
    expect(reauthFresh(at, at + edge, 5)).toBe(true)
    expect(reauthFresh(at, at + edge + 1, 5)).toBe(false)
    // A clock that went backwards does not count.
    expect(reauthFresh(at, at - 1, 5)).toBe(false)
  })

  it('remembers the time for the whole tab until cleared', () => {
    expect(reauthClock.get()).toBeNull()
    reauthClock.mark(42)
    expect(reauthClock.get()).toBe(42)
    reauthClock.clear()
    expect(reauthClock.get()).toBeNull()
  })

  it('sends only the proof of the method', () => {
    const f = form({ code: ' 123456 ', password: 'secret' })
    expect(reauthProof('totp', f)).toEqual({ code: '123456' })
    expect(reauthProof('password', f)).toEqual({ password: 'secret' })
  })

  it('recognises the API asking for a re-verification', () => {
    expect(isReauthRequired(new ApiError(403, 'reauth_required'))).toBe(true)
    expect(isReauthRequired(new ApiError(403, 'forbidden'))).toBe(false)
    expect(isReauthRequired(new Error('reauth_required'))).toBe(false)
  })
})

describe('download problems', () => {
  it('needs nothing for public formats, except an intermediate for chain', () => {
    expect(downloadProblems(form({ format: 'cert' }), ctx({ chainLength: 0 }))).toEqual([])
    expect(downloadProblems(form({ format: 'chain' }), ctx({ chainLength: 0 }))).toEqual([
      'no_intermediates',
    ])
    expect(downloadProblems(form({ format: 'chain' }), ctx())).toEqual([])
  })

  it('stops key formats while the deployment switch is off', () => {
    const off = { ...OPTIONS, private_key_download_enabled: false }
    expect(downloadProblems(form({ format: 'key', reason: 'x' }), ctx({ options: off }))).toEqual([
      'key_download_disabled',
    ])
  })

  it('needs a reason of at most the limit, counted after trimming, in code points', () => {
    expect(downloadProblems(form({ format: 'key', reason: '   ' }), ctx())).toEqual([
      'reason_required',
    ])
    expect(downloadProblems(form({ format: 'key', reason: ' 0123456789 ' }), ctx())).toEqual([])
    expect(downloadProblems(form({ format: 'key', reason: '01234567890' }), ctx())).toEqual([
      'reason_too_long',
    ])
    // Ten emoji are ten characters for the API, twenty UTF-16 units for JavaScript.
    expect(charCount('😀'.repeat(10))).toBe(10)
    expect(downloadProblems(form({ format: 'key', reason: '😀'.repeat(10) }), ctx())).toEqual([])
  })

  it('checks the PFX password length only for PFX', () => {
    const base = { reason: 'renewal' }
    expect(downloadProblems(form({ ...base, format: 'pfx', pfxPassword: 'x'.repeat(11) }), ctx())).toEqual([
      'pfx_password_length',
    ])
    expect(downloadProblems(form({ ...base, format: 'pfx', pfxPassword: 'x'.repeat(12) }), ctx())).toEqual([])
    expect(downloadProblems(form({ ...base, format: 'pfx', pfxPassword: 'x'.repeat(129) }), ctx())).toEqual([
      'pfx_password_length',
    ])
    expect(downloadProblems(form({ ...base, format: 'bundle', pfxPassword: '' }), ctx())).toEqual([])
  })

  it('asks for the proof of the re-verification method when one is needed', () => {
    const base = form({ format: 'key', reason: 'renewal' })
    expect(downloadProblems(base, ctx({ reauth: 'totp' }))).toEqual(['code_format'])
    expect(downloadProblems({ ...base, code: '12345a' }, ctx({ reauth: 'totp' }))).toEqual([
      'code_format',
    ])
    expect(downloadProblems({ ...base, code: ' 123456 ' }, ctx({ reauth: 'totp' }))).toEqual([])
    expect(downloadProblems(base, ctx({ reauth: 'password' }))).toEqual(['password_required'])
    expect(downloadProblems({ ...base, password: 'pw' }, ctx({ reauth: 'password' }))).toEqual([])
    expect(downloadProblems(base, ctx({ reauth: 'enroll' }))).toEqual(['totp_not_enabled'])
    expect(downloadProblems(base, ctx({ reauth: null }))).toEqual([])
  })
})

describe('key download body', () => {
  it('trims the reason and adds the PFX fields only for PFX', () => {
    const f = form({ reason: ' renew ', pfxPassword: 'p'.repeat(12), pfxAlgorithm: '3des' })
    expect(keyDownloadBody({ ...f, format: 'key' })).toEqual({ format: 'key', reason: 'renew' })
    expect(keyDownloadBody({ ...f, format: 'pfx' })).toEqual({
      format: 'pfx',
      reason: 'renew',
      pfx_password: 'p'.repeat(12),
      pfx_algorithm: '3des',
    })
  })

  it('clears the secrets and keeps the rest', () => {
    const f = form({ format: 'pfx', reason: 'r', pfxPassword: 'p', code: '1', password: 'x' })
    clearSecrets(f)
    expect(f).toMatchObject({ format: 'pfx', reason: 'r', pfxPassword: '', code: '', password: '' })
  })
})

describe('chain completion', () => {
  it('summarises the result', () => {
    expect(completionSummary({ changed: true, root_reached: true })).toEqual({
      type: 'success',
      key: 'completed',
    })
    expect(completionSummary({ changed: false, root_reached: true })).toEqual({
      type: 'info',
      key: 'already_complete',
    })
    expect(completionSummary({ changed: true, root_reached: false })).toEqual({
      type: 'warning',
      key: 'partial',
    })
    expect(completionSummary({ changed: false, root_reached: false })).toEqual({
      type: 'warning',
      key: 'not_found',
    })
  })

  it('says a self-signed certificate has nothing to complete', () => {
    expect(completionSummary({ changed: false, root_reached: false }, true)).toEqual({
      type: 'info',
      key: 'self_signed',
    })
    // Anything that did change is reported as usual.
    expect(completionSummary({ changed: true, root_reached: true }, true).key).toBe('completed')
  })

  it('tells retryable, changed and rejected failures apart', () => {
    expect(completionFailure(new ApiError(503, 'egress_unavailable'))).toEqual({ kind: 'retry' })
    expect(completionFailure(new ApiError(504, 'egress_timeout'))).toEqual({ kind: 'retry' })
    expect(completionFailure(new ApiError(409, 'chain_changed'))).toEqual({ kind: 'changed' })
    const finding = { code: 'expired', severity: 'reject', fingerprint: 'ab', detail: {} }
    expect(
      completionFailure(
        new ApiError(422, 'certificate_rejected', [], { code: 'certificate_rejected', findings: [finding] }),
      ),
    ).toEqual({ kind: 'rejected', findings: [finding] })
    expect(completionFailure(new ApiError(403, 'forbidden'))).toEqual({ kind: 'other' })
    expect(completionFailure(new Error('x'))).toEqual({ kind: 'other' })
  })
})
