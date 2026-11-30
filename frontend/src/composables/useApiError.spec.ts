import { describe, expect, it } from 'vitest'
import { createApp } from 'vue'

import { ApiError } from '@/api/client'
import { i18n } from '@/i18n'

import { useApiError } from './useApiError'

/** Run the composable inside a tiny app so useI18n works. */
function describer(): (error: unknown) => string {
  let fn: ((error: unknown) => string) | undefined
  createApp({
    setup() {
      fn = useApiError()
      return () => null
    },
  })
    .use(i18n)
    .mount(document.createElement('div'))
  if (!fn) throw new Error('composable did not run')
  return fn
}

describe('useApiError', () => {
  it('uses the text of a known code', () => {
    expect(describer()(new ApiError(409, 'username_taken'))).toBe('帳號已被使用')
  })

  it('shows the HTTP status and the code of an unknown one', () => {
    const describe = describer()
    expect(describe(new ApiError(403, 'some_code'))).toBe('操作失敗（403 some_code）')
    expect(describe(new ApiError(502, 'http_502'))).toBe('操作失敗（502 http_502）')
  })

  it('says what happened for errors that are not API errors', () => {
    const text = describer()(
      new TypeError('Failed to fetch dynamically imported module: /assets/x.js'),
    )
    expect(text).toContain('TypeError: Failed to fetch dynamically imported module')
    expect(text).not.toContain('unknown')
    expect(describer()('boom')).toContain('boom')
  })

  it('lists the broken password rules', () => {
    const error = new ApiError(422, 'password_policy_violation', ['too_short', 'common_password'])
    expect(describer()(error)).toBe('密碼不符合密碼規則：長度不足、屬於常見的弱密碼')
  })

  it('lists the domains of a domain error as they are', () => {
    const describe = describer()
    expect(describe(new ApiError(422, 'idp_domain_public', ['gmail.com', 'outlook.com']))).toBe(
      '公用信箱網域不可設為外部帳號來源的網域：gmail.com、outlook.com',
    )
    expect(describe(new ApiError(422, 'public_domain_in_use', ['acme.test']))).toBe(
      '網域已是外部帳號來源的網域，不可列為公用信箱網域：acme.test',
    )
  })
})
