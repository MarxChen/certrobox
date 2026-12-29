import { describe, expect, it } from 'vitest'
import { createApp } from 'vue'

import { ApiError } from '@/api/client'
import { i18n } from '@/i18n'

import { useInventoryReadError } from './useInventoryReadError'

describe('a failed read of the device', () => {
  let text!: (e: unknown) => string
  createApp({
    setup() {
      text = useInventoryReadError()
      return () => null
    },
  })
    .use(i18n)
    .mount(document.createElement('div'))

  it('says what the device refused, and nothing about a certificate', () => {
    const reason = 'permission denied: GET system_vdom'
    const refused = { code: 'device_rejected', reason }
    expect(text(new ApiError(502, 'device_rejected', [], refused))).toBe(
      `從設備讀取失敗：設備拒絕了這個要求（${reason}）`,
    )
  })

  it('has the code alone when there is no reason', () => {
    expect(text(new ApiError(502, 'device_timeout'))).toBe('從設備讀取失敗：設備回應逾時')
  })

  it('reads like any other API error otherwise', () => {
    expect(text(new ApiError(409, 'username_taken'))).toBe('帳號已被使用')
  })
})
