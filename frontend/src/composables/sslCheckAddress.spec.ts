import { describe, expect, it } from 'vitest'

import { firstAddress, listensOn, refilled, segmentsOf } from './sslCheckAddress'

describe('segmentsOf', () => {
  it('is null for what the device did not tell', () => {
    expect(segmentsOf('172.16.0.63:443;;...')).toEqual(['172.16.0.63:443', null, null])
    expect(segmentsOf(undefined)).toEqual([])
  })
})

describe('firstAddress', () => {
  it('takes the first port', () => {
    expect(firstAddress('172.16.0.63:443')).toBe('172.16.0.63:443')
    expect(firstAddress('172.16.0.64:80-90 100')).toBe('172.16.0.64:80')
    expect(firstAddress('[2001:db8::1]:443')).toBe('[2001:db8::1]:443')
    expect(firstAddress(null)).toBeNull()
  })
})

describe('listensOn', () => {
  const v4 = '172.16.0.63:443 8000-8010'
  const v6 = '[2001:db8::1]:443'

  it('accepts every port, however the address is written', () => {
    for (const text of [
      '172.16.0.63:443',
      '172.16.0.63',
      'www.example.com@172.16.0.63',
      ' www.example.com@172.16.0.63:8005 ',
      'https://172.16.0.63/path',
    ]) {
      expect(listensOn(v4, text), text).toBe(true)
    }
    expect(listensOn(v6, 'www.example.com@[2001:DB8:0::1]:443')).toBe(true)
    expect(listensOn(v6, '2001:db8::1')).toBe(true)
  })

  it('refuses another address or port', () => {
    for (const text of ['172.16.0.64:443', '172.16.0.63:8443', 'www.example.com@[2001:db8::2]']) {
      expect(listensOn(v4, text), text).toBe(false)
    }
  })

  it('cannot tell without an IP', () => {
    for (const text of ['', 'www.example.com:443', '999.1.1.1:443']) {
      expect(listensOn(v4, text), text).toBeNull()
    }
  })
})

describe('refilled', () => {
  it('fills an empty field and replaces only what it filled itself', () => {
    expect(refilled('', null, '172.16.0.63:443')).toBe('172.16.0.63:443')
    expect(refilled('172.16.0.63:443', '172.16.0.63:443', '172.16.0.64:443')).toBe('172.16.0.64:443')
    expect(refilled('172.16.0.63:443', '172.16.0.63:443', null)).toBe('')
    expect(refilled('www.example.com@172.16.0.63:443', '172.16.0.63:443', '172.16.0.64:443')).toBe(
      'www.example.com@172.16.0.63:443',
    )
  })
})
