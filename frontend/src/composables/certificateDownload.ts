/**
 * Logic of the certificate download dialog and the chain completion result (M2 WP-7c), kept
 * out of the components so it can be tested without mounting them. The API checks everything
 * again; these rules only decide what the screen offers and when it may send.
 */
import type { AccountType } from '@/api/auth'
import {
  KEY_FORMATS,
  type ChainCompletionResult,
  type DownloadFormat,
  type DownloadOptions,
  type Finding,
  type KeyDownloadBody,
  type KeyFormat,
  type PfxAlgorithm,
} from '@/api/certificates'
import { ApiError } from '@/api/client'

import { rejectedFindings } from './certificateCreate'

export function isKeyFormat(format: DownloadFormat): format is KeyFormat {
  return (KEY_FORMATS as readonly string[]).includes(format)
}

/** Length as the API counts it (Python: code points, not UTF-16 units). */
export function charCount(text: string): number {
  return [...text].length
}

// --- re-verification (M2-Q03 C) ------------------------------------------------------------

/**
 * How this account re-verifies for a private key download: TOTP when it has it, the login
 * password for a local account without TOTP; an external account without TOTP has to set it
 * up first (it has no local password).
 */
export type ReauthMethod = 'totp' | 'password' | 'enroll'

export function reauthMethod(me: { totp_enabled: boolean; account_type: AccountType }): ReauthMethod {
  if (me.totp_enabled) return 'totp'
  return me.account_type === 'local' ? 'password' : 'enroll'
}

/** Seconds kept back from the server's window, so a re-verification is not used at its edge. */
export const REAUTH_MARGIN_SECONDS = 30

/**
 * A re-verification made from this screen at `at` (ms) still counts. Only a hint: the server
 * decides (a TOTP login also counts there, and another tab may have re-verified); when it
 * answers `reauth_required`, the screen asks again.
 */
export function reauthFresh(at: number | null, now: number, maxAgeMinutes: number): boolean {
  if (at === null) return false
  const age = now - at
  return age >= 0 && age <= maxAgeMinutes * 60_000 - REAUTH_MARGIN_SECONDS * 1000
}

let lastReauthAt: number | null = null

/** When this tab last re-verified (module state: shared by every dialog of the tab). */
export const reauthClock = {
  get: (): number | null => lastReauthAt,
  mark: (at: number = Date.now()): void => {
    lastReauthAt = at
  },
  clear: (): void => {
    lastReauthAt = null
  },
}

// --- the form -------------------------------------------------------------------------------

export interface DownloadForm {
  format: DownloadFormat
  /** Required for key formats; written to the audit log as given. */
  reason: string
  pfxPassword: string
  pfxAlgorithm: PfxAlgorithm
  /** TOTP code or login password, for the re-verification. */
  code: string
  password: string
}

export function emptyDownloadForm(): DownloadForm {
  return {
    format: 'fullchain',
    reason: '',
    pfxPassword: '',
    pfxAlgorithm: 'aes256',
    code: '',
    password: '',
  }
}

/** Clear everything secret (after each send, successful or not). */
export function clearSecrets(form: DownloadForm): void {
  form.pfxPassword = ''
  form.code = ''
  form.password = ''
}

export type DownloadProblem =
  | 'no_intermediates'
  | 'key_download_disabled'
  | 'reason_required'
  | 'reason_too_long'
  | 'pfx_password_length'
  | 'code_format'
  | 'password_required'
  | 'totp_not_enabled'

export interface DownloadContext {
  options: DownloadOptions
  /** Intermediates stored with the version (`chain` needs at least one). */
  chainLength: number
  /** The method to re-verify with now, or null when a recent one still counts. */
  reauth: ReauthMethod | null
}

const TOTP_CODE = /^\d{6}$/

/** What keeps the form from being sent, in the order the fields appear. */
export function downloadProblems(form: DownloadForm, ctx: DownloadContext): DownloadProblem[] {
  if (!isKeyFormat(form.format)) {
    return form.format === 'chain' && ctx.chainLength === 0 ? ['no_intermediates'] : []
  }
  if (!ctx.options.private_key_download_enabled) return ['key_download_disabled']
  const problems: DownloadProblem[] = []
  const reason = form.reason.trim()
  if (!reason) problems.push('reason_required')
  else if (charCount(reason) > ctx.options.reason_max_length) problems.push('reason_too_long')
  if (form.format === 'pfx') {
    const length = charCount(form.pfxPassword)
    if (
      length < ctx.options.pfx_password_min_length ||
      length > ctx.options.pfx_password_max_length
    ) {
      problems.push('pfx_password_length')
    }
  }
  if (ctx.reauth === 'totp' && !TOTP_CODE.test(form.code.trim())) problems.push('code_format')
  if (ctx.reauth === 'password' && !form.password) problems.push('password_required')
  if (ctx.reauth === 'enroll') problems.push('totp_not_enabled')
  return problems
}

/** The body of a key download; the PFX fields only for PFX. */
export function keyDownloadBody(form: DownloadForm & { format: KeyFormat }): KeyDownloadBody {
  const body: KeyDownloadBody = { format: form.format, reason: form.reason.trim() }
  if (form.format === 'pfx') {
    body.pfx_password = form.pfxPassword
    body.pfx_algorithm = form.pfxAlgorithm
  }
  return body
}

/** The re-verification request for the method. */
export function reauthProof(
  method: 'totp' | 'password',
  form: DownloadForm,
): { code: string } | { password: string } {
  return method === 'totp' ? { code: form.code.trim() } : { password: form.password }
}

/** The API asks for a (new) re-verification. */
export function isReauthRequired(error: unknown): boolean {
  return error instanceof ApiError && error.code === 'reauth_required'
}

// --- chain completion -----------------------------------------------------------------------

export type CompletionSummary =
  | 'completed'
  | 'already_complete'
  | 'self_signed'
  | 'partial'
  | 'not_found'

/**
 * Alert type and text key of a completion result. A self-signed leaf has nothing above it: the
 * API reports no root (the leaf is not a root of its own chain) and does not ask the worker.
 */
export function completionSummary(
  result: Pick<ChainCompletionResult, 'changed' | 'root_reached'>,
  selfSigned = false,
): {
  type: 'success' | 'info' | 'warning'
  key: CompletionSummary
} {
  if (selfSigned && !result.changed && !result.root_reached) {
    return { type: 'info', key: 'self_signed' }
  }
  if (result.root_reached) {
    return result.changed
      ? { type: 'success', key: 'completed' }
      : { type: 'info', key: 'already_complete' }
  }
  return result.changed
    ? { type: 'warning', key: 'partial' }
    : { type: 'warning', key: 'not_found' }
}

/** Per-URL AIA results the screen has a text for (others show the code). */
export const AIA_RESULTS = [
  'ok',
  'aia_unsupported_scheme',
  'egress_not_allowed',
  'egress_unreachable',
  'egress_timeout',
  'aia_http_error',
  'aia_too_large',
  'aia_unparseable',
  'aia_too_many_redirects',
] as const

/**
 * How a failed completion is shown: `retry` (no worker or no answer in time: try again later),
 * `changed` (the chain changed meanwhile: reload), `rejected` (the new chain failed the import
 * checks: list the findings), else the plain error text.
 */
export type CompletionFailure =
  | { kind: 'retry' }
  | { kind: 'changed' }
  | { kind: 'rejected'; findings: Finding[] }
  | { kind: 'other' }

export function completionFailure(error: unknown): CompletionFailure {
  if (!(error instanceof ApiError)) return { kind: 'other' }
  if (error.status === 503 || error.status === 504) return { kind: 'retry' }
  if (error.status === 409 && error.code === 'chain_changed') return { kind: 'changed' }
  const findings = rejectedFindings(error)
  return findings ? { kind: 'rejected', findings } : { kind: 'other' }
}
