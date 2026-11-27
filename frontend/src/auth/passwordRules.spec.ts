import { describe, expect, it } from 'vitest'

import { DEFAULT_RULES, type PasswordRules } from '@/api/passwordPolicies'

import { checkRules } from './passwordRules'

const STRICT: PasswordRules = {
  ...DEFAULT_RULES,
  min_length: 16,
  min_upper: 2,
  min_lower: 1,
  min_digit: 2,
  min_symbol: 1,
}

function failing(rules: PasswordRules, password: string, username = 'alice'): string[] {
  return checkRules(rules, password, username)
    .filter((r) => !r.ok)
    .map((r) => r.code)
}

describe('checkRules', () => {
  it('skips the username rule when the policy switches it off', () => {
    const rules = { ...DEFAULT_RULES, check_username: false }
    expect(checkRules(rules, '', 'alice').map((r) => r.code)).toEqual(['too_short'])
    expect(failing(rules, 'my-alice-passphrase')).toEqual([])
    expect(failing(DEFAULT_RULES, 'my-alice-passphrase')).toEqual(['contains_username'])
  })

  it('lists only the rules the policy has', () => {
    expect(checkRules(DEFAULT_RULES, '', 'alice').map((r) => r.code)).toEqual([
      'too_short',
      'contains_username',
    ])
    expect(checkRules(STRICT, '', 'alice').map((r) => [r.code, r.count])).toEqual([
      ['too_short', 16],
      ['needs_upper', 2],
      ['needs_lower', 1],
      ['needs_digit', 2],
      ['needs_symbol', 1],
      ['contains_username', undefined],
    ])
  })

  it('agrees with the server rules', () => {
    expect(failing(DEFAULT_RULES, 'correct horse battery')).toEqual([])
    expect(failing(DEFAULT_RULES, 'short')).toEqual(['too_short'])
    expect(failing(STRICT, 'AB cd 12 ! long enough')).toEqual([])
    expect(failing(STRICT, 'Ab cd 1 long enough')).toEqual([
      'needs_upper',
      'needs_digit',
      'needs_symbol',
    ])
    // A space is not a symbol; every printable ASCII punctuation character is.
    expect(failing({ ...DEFAULT_RULES, min_symbol: 1 }, 'no symbols here at all')).toEqual([
      'needs_symbol',
    ])
    for (const symbol of '!"#$%&\'()*+,-./:;<=>?@[\\]^_`{|}~') {
      expect(failing({ ...DEFAULT_RULES, min_symbol: 1 }, `long password ${symbol}`)).toEqual([])
    }
  })

  it('rejects the username in any case, and the local part of an email-like username', () => {
    expect(failing(DEFAULT_RULES, 'my-ALICE-passphrase')).toEqual(['contains_username'])
    expect(failing(DEFAULT_RULES, 'a long bob passphrase', 'bob@example.com')).toEqual([
      'contains_username',
    ])
    expect(failing(DEFAULT_RULES, 'a long xy passphrase', 'xy')).toEqual([])
  })

  it('counts characters, not UTF-16 code units', () => {
    expect(failing({ ...DEFAULT_RULES, min_length: 8 }, '😀😀😀😀😀😀😀😀')).toEqual([])
    expect(failing({ ...DEFAULT_RULES, min_length: 8 }, '😀😀😀😀')).toEqual(['too_short'])
  })
})
