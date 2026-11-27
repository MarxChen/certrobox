/**
 * Password rules the browser can check while typing, mirroring check_password in
 * backend/app/auth/password_policy.py. Only a convenience: the server checks again, and also
 * checks the rules that cannot be checked here (common-password list, history).
 */

import type { PasswordRules } from '@/api/passwordPolicies'

const UPPER = /[A-Z]/g
const LOWER = /[a-z]/g
const DIGIT = /[0-9]/g
// Python's string.punctuation: printable ASCII that is not a letter, digit or space.
const SYMBOL = /[!-/:-@[-`{-~]/g
const MIN_USERNAME_CHECK = 3

export type RuleCode =
  | 'too_short'
  | 'needs_upper'
  | 'needs_lower'
  | 'needs_digit'
  | 'needs_symbol'
  | 'contains_username'

export interface RuleCheck {
  code: RuleCode
  /** Requirement count shown with the rule (length or minimum characters). */
  count?: number
  ok: boolean
}

function count(password: string, pattern: RegExp): number {
  return password.match(pattern)?.length ?? 0
}

function usernameParts(username: string): string[] {
  const name = username.toLowerCase()
  const parts = [name]
  if (name.includes('@')) parts.push(name.split('@', 1)[0] ?? '')
  return parts.filter((p) => p.length >= MIN_USERNAME_CHECK)
}

/** Every rule that applies under `rules`, and whether `password` meets it. */
export function checkRules(rules: PasswordRules, password: string, username: string): RuleCheck[] {
  const out: RuleCheck[] = [
    { code: 'too_short', count: rules.min_length, ok: [...password].length >= rules.min_length },
  ]
  const classes: [RuleCode, RegExp, number][] = [
    ['needs_upper', UPPER, rules.min_upper],
    ['needs_lower', LOWER, rules.min_lower],
    ['needs_digit', DIGIT, rules.min_digit],
    ['needs_symbol', SYMBOL, rules.min_symbol],
  ]
  for (const [code, pattern, needed] of classes) {
    if (needed > 0) out.push({ code, count: needed, ok: count(password, pattern) >= needed })
  }
  if (rules.check_username) {
    const lowered = password.toLowerCase()
    out.push({
      code: 'contains_username',
      ok: !usernameParts(username).some((part) => lowered.includes(part)),
    })
  }
  return out
}
