import { describe, expect, it } from 'vitest'

import {
  idlePhase,
  idleTimes,
  isActivityMessage,
  secondsLeft,
  warningLeadMs,
  writeResolutionMs,
} from './idleLogout'

const T0 = Date.UTC(2026, 11, 11, 8, 0, 0)
const S = 1000
const M = 60 * S

describe('idle logout timing', () => {
  it('matches the server write interval: min(60 s, limit / 10)', () => {
    expect(writeResolutionMs(1)).toBe(6 * S)
    expect(writeResolutionMs(5)).toBe(30 * S)
    expect(writeResolutionMs(10)).toBe(60 * S)
    expect(writeResolutionMs(480)).toBe(60 * S)
  })

  it('warns 60 s ahead, or half the limit when that is shorter', () => {
    expect(warningLeadMs(30)).toBe(60 * S)
    expect(warningLeadMs(2)).toBe(60 * S)
    expect(warningLeadMs(1)).toBe(30 * S)
  })

  it('places the deadline early by one write interval (30 minutes)', () => {
    expect(idleTimes(T0, 30)).toEqual({ expireAt: T0 + 29 * M, warnAt: T0 + 28 * M })
    expect(idlePhase(T0 + 28 * M - 1, T0, 30)).toBe('active')
    expect(idlePhase(T0 + 28 * M, T0, 30)).toBe('warning')
    expect(idlePhase(T0 + 29 * M, T0, 30)).toBe('expired')
  })

  it('still leaves time to react at the 1-minute minimum', () => {
    // Deadline 54 s, warning from 24 s: half a minute to press "continue".
    expect(idleTimes(T0, 1)).toEqual({ expireAt: T0 + 54 * S, warnAt: T0 + 24 * S })
    expect(idlePhase(T0 + 23 * S, T0, 1)).toBe('active')
    expect(idlePhase(T0 + 24 * S, T0, 1)).toBe('warning')
    expect(idlePhase(T0 + 54 * S, T0, 1)).toBe('expired')
  })

  it('restarts from the latest activity', () => {
    expect(idlePhase(T0 + 29 * M, T0 + 10 * M, 30)).toBe('active')
  })

  it('counts down whole seconds and never below zero', () => {
    expect(secondsLeft(T0 + 28 * M, T0, 30)).toBe(60)
    expect(secondsLeft(T0 + 28 * M + 500, T0, 30)).toBe(60)
    expect(secondsLeft(T0 + 28 * M + 1500, T0, 30)).toBe(59)
    expect(secondsLeft(T0 + 31 * M, T0, 30)).toBe(0)
  })
})

describe('activity messages between tabs', () => {
  it('accepts only well-formed activity messages', () => {
    expect(isActivityMessage({ type: 'activity', at: T0 })).toBe(true)
    expect(isActivityMessage({ type: 'activity', at: '1' })).toBe(false)
    expect(isActivityMessage({ type: 'activity', at: Number.NaN })).toBe(false)
    expect(isActivityMessage({ type: 'logout', at: T0 })).toBe(false)
    expect(isActivityMessage(null)).toBe(false)
    expect(isActivityMessage('activity')).toBe(false)
  })
})
