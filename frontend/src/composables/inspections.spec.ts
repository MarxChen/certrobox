import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest'

import type { AddressReport, CertInfo, CheckFinding, InspectionReport } from '@/api/inspections'

import {
  addressFindings,
  anyPending,
  bannerPlatforms,
  chainLayers,
  commonName,
  findingParams,
  firstAddress,
  parseTargets,
  pemOf,
  platformPaths,
  reportFileName,
  resultBadge,
  sentRows,
  storedLayers,
  usePoller,
  worstSeverity,
} from './inspections'

const NOW = '2026-12-07T00:00:00+00:00'

function cert(sha256: string, subject: string, issuer: string, selfSigned = false): CertInfo {
  return {
    sha256,
    der_b64: 'QUJD',
    subject,
    issuer,
    serial: '01',
    not_before: NOW,
    not_after: NOW,
    key: 'RSA 2048',
    signature_hash: 'sha256',
    is_ca: true,
    self_signed: selfSigned,
    san_dns: [],
    san_ip: [],
  }
}

function finding(code: string, severity: CheckFinding['severity'], sha256: string | null = null): CheckFinding {
  return { code, severity, sha256, detail: {} }
}

/** leaf L ← intermediate I ← cross X (G3 by the old root) ← root R; G3 also self-signed. */
function address(over: Partial<AddressReport> = {}): AddressReport {
  return {
    ip: '192.0.2.10',
    probe_result: 'ok',
    tls_version: 'TLSv1.3',
    protocols: {},
    verdict: 'warning',
    certificates: [
      cert('L', 'CN=www.example.com', 'CN=Sub CA'),
      cert('I', 'CN=Sub CA', 'CN=Root G3'),
      cert('X', 'CN=Root G3', 'CN=Old Root'),
      cert('G', 'CN=Root G3', 'CN=Root G3', true),
      cert('R', 'CN=Old Root', 'CN=Old Root', true),
    ],
    sent: [
      { position: 1, expected_position: 1, sha256: 'L', role: 'leaf' },
      { position: 2, expected_position: 3, sha256: 'X', role: 'intermediate' },
      { position: 3, expected_position: 2, sha256: 'I', role: 'intermediate' },
    ],
    expected_chain: [
      { sha256: 'L', role: 'leaf', source: 'sent' },
      { sha256: 'I', role: 'intermediate', source: 'sent' },
      { sha256: 'X', role: 'intermediate', source: 'sent' },
      { sha256: 'R', role: 'root', source: 'trust_store' },
    ],
    platforms: [
      {
        platform: 'mozilla',
        result: 'trusted',
        path: ['L', 'I', 'G'],
        reasons: [],
        store_version_id: null,
        constraints: {},
        unparsed: [],
      },
    ],
    revocation: [{ sha256: 'I', status: 'good', method: 'ocsp', reason: null, revoked_at: null }],
    server: null,
    findings: [finding('order_wrong', 'warning'), finding('revoked', 'error', 'I'), finding('root_sent', 'info', 'I')],
    policies: [],
    ...over,
  }
}

function report(...addresses: AddressReport[]): InspectionReport {
  return {
    host: 'www.example.com',
    port: 443,
    sni: 'www.example.com',
    checked_at: NOW,
    verdict: 'warning',
    addresses,
    findings: [finding('leaf_differs', 'warning')],
  }
}

describe('badges', () => {
  it('pending and failed results show their status, done ones their verdict', () => {
    expect(resultBadge({ status: 'running', verdict: null })).toEqual({
      level: 'running',
      key: 'statuses.running',
    })
    expect(resultBadge({ status: 'failed', verdict: null }).level).toBe('critical')
    expect(resultBadge({ status: 'done', verdict: 'ok' })).toEqual({ level: 'valid', key: 'verdicts.ok' })
    expect(resultBadge({ status: 'done', verdict: 'warning' }).level).toBe('soon')
    expect(anyPending([{ status: 'done' }, { status: 'queued' }])).toBe(true)
    expect(anyPending([{ status: 'done' }, { status: 'failed' }])).toBe(false)
  })

  it('the worst severity wins', () => {
    expect(worstSeverity([])).toBeNull()
    expect(worstSeverity([finding('a', 'info'), finding('b', 'warning')])).toBe('warning')
    expect(worstSeverity([finding('a', 'warning'), finding('b', 'error')])).toBe('error')
  })
})

describe('input and names', () => {
  it('one target per line, blanks dropped', () => {
    expect(parseTargets(' a.example \r\n\n b.example:8443\n  ')).toEqual(['a.example', 'b.example:8443'])
  })

  it('the CN of a name, escaped commas kept', () => {
    expect(commonName('CN=www.example.com,O=Example,C=TW')).toBe('www.example.com')
    expect(commonName('O=Example,CN=Acme\\, Inc.')).toBe('Acme, Inc.')
    expect(commonName('O=No CN')).toBe('O=No CN')
  })

  it('PEM lines are 64 characters', () => {
    const pem = pemOf('A'.repeat(100))
    expect(pem.split('\n')).toEqual([
      '-----BEGIN CERTIFICATE-----',
      'A'.repeat(64),
      'A'.repeat(36),
      '-----END CERTIFICATE-----',
      '',
    ])
  })
})

describe('sent certificates and the chain', () => {
  it('"目前 → 應在" marks the certificates out of place', () => {
    const rows = sentRows(address())
    expect(rows.map((r) => [r.position, r.expected, r.moved])).toEqual([
      [1, 1, false],
      [2, 3, true],
      [3, 2, true],
    ])
    // Findings of a certificate, errors first.
    expect(rows[2]?.findings.map((f) => f.code)).toEqual(['revoked', 'root_sent'])
    expect(rows[2]?.worst).toBe('error')
  })

  it('layers top to bottom; an intermediate with a self-signed twin is a cross certificate', () => {
    const layers = chainLayers(address())
    expect(layers.map((l) => [l.level, l.kind])).toEqual([
      [1, 'leaf'],
      [2, 'intermediate'],
      [3, 'cross'],
      [4, 'root'],
    ])
    expect(layers[1]?.revocation?.status).toBe('good')
    expect(layers[1]?.worst).toBe('error')
    expect(layers[0]?.worst).toBeNull()
  })

  it('a stored chain becomes layers without judgement (WP-6b)', () => {
    const entry = {
      kind: 'leaf' as const,
      subject_dn: 'CN=www.example.com',
      issuer_dn: 'CN=Test CA',
      self_signed: false,
      fingerprint_sha256: 'a'.repeat(64),
      serial_number: '1a2b',
      not_before: NOW,
      not_after: NOW,
    }
    const inter = { ...entry, kind: 'intermediate' as const, subject_dn: 'CN=Test CA', fingerprint_sha256: 'b'.repeat(64) }
    const layers = storedLayers([entry, inter])
    expect(layers.map((l) => [l.level, l.kind, l.sha256.slice(0, 1)])).toEqual([
      [1, 'leaf', 'a'],
      [2, 'intermediate', 'b'],
    ])
    expect(layers.every((l) => l.findings.length === 0 && l.revocation === null)).toBe(true)
    expect(layers[0]?.cert?.subject).toBe('CN=www.example.com')
  })

  it('platform paths by name', () => {
    expect(platformPaths(address())[0]?.names).toEqual(['www.example.com', 'Sub CA', 'Root G3'])
  })
})

describe('addresses', () => {
  it('report findings come with each address, errors first', () => {
    const r = report(address())
    expect(addressFindings(r, address()).map((f) => f.code)).toEqual([
      'revoked',
      'leaf_differs',
      'order_wrong',
      'root_sent',
    ])
  })

  it('the first address with a chain is shown first', () => {
    const down = address({ ip: '2001:db8::1', probe_result: 'egress_unreachable', expected_chain: [] })
    expect(firstAddress(report(down, address()))).toBe(1)
    expect(firstAddress(report(down))).toBe(0)
  })

  it('the banner trusts a platform only when no address says otherwise', () => {
    const bad = address({
      platforms: address().platforms.map((p) => ({ ...p, result: 'untrusted' as const })),
    })
    expect(bannerPlatforms(report(address(), bad)).map((p) => p.result)).toEqual(['untrusted'])
    expect(bannerPlatforms(report(address())).map((p) => p.result)).toEqual(['trusted'])
  })
})

describe('finding parameters', () => {
  const format = {
    certName: (sha: string) => `<${sha}>`,
    date: (iso: string) => `D(${iso})`,
    list: (items: string[]) => items.join('/'),
    platform: (code: string) => code.toUpperCase(),
  }

  it('lists, dates, platforms and the certificate name', () => {
    const f: CheckFinding = {
      code: 'x',
      severity: 'error',
      sha256: 'L',
      detail: { platforms: ['apple', 'chrome'], not_after: NOW, sent: ['2', '1'], days: 30, flag: true, none: null },
    }
    expect(findingParams(f, format)).toEqual({
      platforms: 'APPLE/CHROME',
      not_after: `D(${NOW})`,
      sent: '2/1',
      days: 30,
      cert: '<L>',
    })
  })
})

describe('export', () => {
  it('file name from host and day', () => {
    expect(
      reportFileName({ kind: 'online', created_at: NOW, report: report(address()) }),
    ).toBe('inspection-www.example.com-20261207.json')
    expect(reportFileName({ kind: 'file', created_at: NOW, report: null })).toBe(
      'inspection-file-20261207.json',
    )
  })
})

describe('usePoller', () => {
  beforeEach(() => {
    vi.useFakeTimers()
  })
  afterEach(() => {
    vi.useRealTimers()
  })

  it('repeats while pending and stops when done', async () => {
    const answers = [true, true, false]
    const step = vi.fn(() => Promise.resolve(answers.shift() ?? false))
    const poller = usePoller(step, 1000)
    poller.start()
    await vi.advanceTimersByTimeAsync(0)
    expect(step).toHaveBeenCalledTimes(1)
    await vi.advanceTimersByTimeAsync(1000)
    await vi.advanceTimersByTimeAsync(1000)
    expect(step).toHaveBeenCalledTimes(3)
    await vi.advanceTimersByTimeAsync(5000)
    expect(step).toHaveBeenCalledTimes(3)
    expect(poller.expired.value).toBe(false)
  })

  it('gives up after the limit and can be started again', async () => {
    const step = vi.fn(() => Promise.resolve(true))
    const poller = usePoller(step, 1000, 2500)
    poller.start()
    await vi.advanceTimersByTimeAsync(10_000)
    expect(step).toHaveBeenCalledTimes(4)
    expect(poller.expired.value).toBe(true)
    poller.start()
    expect(poller.expired.value).toBe(false)
    poller.stop()
    await vi.advanceTimersByTimeAsync(10_000)
    expect(step).toHaveBeenCalledTimes(5)
  })
})
