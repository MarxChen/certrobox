import { describe, expect, it } from 'vitest'

import type { CertVersion, Finding, ImportOptions } from '@/api/certificates'
import { ApiError } from '@/api/client'

import {
  bytesToBase64,
  checkUpload,
  emptyIssueForm,
  fileToBase64,
  findingKey,
  findingParams,
  issueFormFrom,
  issueFormReady,
  issueSpec,
  mergeFiles,
  parseSan,
  rejectedFindings,
  selfSignedSpec,
  sortFindings,
  uploadBody,
} from './certificateCreate'

function finding(code: string, severity: Finding['severity'], detail = {}): Finding {
  return { code, severity, fingerprint: null, detail }
}

const OPTIONS: ImportOptions = {
  private_key_upload_enabled: true,
  max_bytes: 100,
  max_files: 2,
  max_certs: 10,
  password_max_length: 8,
}

describe('findings', () => {
  it('lists rejections first, then warnings, then information, keeping the API order', () => {
    const list = [
      finding('root_not_stored', 'info'),
      finding('missing_intermediate', 'warning'),
      finding('expired', 'reject'),
      finding('leaf_without_san', 'warning'),
      finding('private_key_mismatch', 'reject'),
    ]
    expect(sortFindings(list).map((f) => f.code)).toEqual([
      'expired',
      'private_key_mismatch',
      'missing_intermediate',
      'leaf_without_san',
      'root_not_stored',
    ])
  })

  it('reads the findings of a rejected import only', () => {
    const findings = [finding('expired', 'reject', { not_after: '2020-01-01T00:00:00+00:00' })]
    const rejected = new ApiError(422, 'certificate_rejected', [], {
      code: 'certificate_rejected',
      findings: [...findings, { code: 'broken' }, 'text'],
    })
    expect(rejectedFindings(rejected)).toEqual(findings)
    expect(rejectedFindings(new ApiError(422, 'certificate_rejected'))).toEqual([])
    expect(rejectedFindings(new ApiError(409, 'certificate_name_taken'))).toBeNull()
    expect(rejectedFindings(new Error('x'))).toBeNull()
  })

  it('counts files from 1, formats dates and drops flags from the text parameters', () => {
    const f = finding('cross_certificate', 'warning', {
      file: 0,
      not_after: '2027-01-01T00:00:00+00:00',
      subject: 'CN=X',
      selected: true,
    })
    expect(findingParams(f, (iso) => `<${iso.slice(0, 4)}>`)).toEqual({
      file: 1,
      not_after: '<2027>',
      subject: 'CN=X',
    })
    expect(findingKey(f)).toBe('cross_certificate_selected')
    expect(findingKey({ ...f, detail: { selected: false } })).toBe('cross_certificate')
    expect(findingKey(finding('expired', 'reject'))).toBe('expired')
  })
})

describe('upload', () => {
  it('checks the count, total size and password length before reading the files', () => {
    expect(checkUpload([], 0, OPTIONS)?.code).toBe('empty_import')
    expect(checkUpload([1, 1, 1], 0, OPTIONS)).toMatchObject({
      code: 'too_many_files',
      severity: 'reject',
      detail: { limit: 2 },
    })
    expect(checkUpload([60, 41], 0, OPTIONS)).toMatchObject({
      code: 'import_too_large',
      detail: { limit: 100 },
    })
    expect(checkUpload([10], 9, OPTIONS)).toMatchObject({
      code: 'password_too_long',
      detail: { limit: 8 },
    })
    expect(checkUpload([60, 40], 8, OPTIONS)).toBeNull()
    // Without the options the API is the only check.
    expect(checkUpload([10, 10, 10], 99, null)).toBeNull()
  })

  it('encodes bytes as base64, also beyond one chunk', async () => {
    expect(bytesToBase64(new Uint8Array([0, 1, 2, 250, 255]))).toBe('AAEC+v8=')
    const big = new Uint8Array(0x8000 * 2 + 3).map((_, i) => i % 256)
    expect(atob(bytesToBase64(big)).length).toBe(big.length)
    expect(await fileToBase64(new Blob(['hello']))).toBe('aGVsbG8=')
  })

  it('builds the request body and leaves an empty password out', async () => {
    expect(await uploadBody([new Blob(['a']), new Blob(['b'])], '')).toEqual({
      files: [{ data: 'YQ==' }, { data: 'Yg==' }],
    })
    expect(await uploadBody([new Blob(['a'])], 'pw')).toEqual({
      files: [{ data: 'YQ==' }],
      password: 'pw',
    })
  })

  it('keeps a file chosen twice only once', () => {
    const a = new File(['a'], 'a.pem', { lastModified: 1 })
    const b = new File(['bb'], 'b.key', { lastModified: 2 })
    const again = new File(['a'], 'a.pem', { lastModified: 1 })
    expect(mergeFiles([a], [b, again]).map((f) => f.name)).toEqual(['a.pem', 'b.key'])
  })
})

describe('self-signed and CSR forms', () => {
  it('reads SAN entries one per line, tells IP addresses apart and drops duplicates', () => {
    expect(parseSan(' www.example.com\n*.Example.com, WWW.example.com\n\n192.0.2.1 2001:db8::1 ')).toEqual([
      { type: 'dns', value: 'www.example.com' },
      { type: 'dns', value: '*.Example.com' },
      { type: 'ip', value: '192.0.2.1' },
      { type: 'ip', value: '2001:db8::1' },
    ])
    expect(parseSan('  \n ')).toEqual([])
  })

  it('sends only the filled subject fields, the country in capitals', () => {
    const form = { ...emptyIssueForm(), cn: ' www.example.com ', o: 'Acme', c: 'tw', san: 'www.example.com' }
    expect(issueSpec(form)).toEqual({
      algorithm: 'rsa2048',
      subject: { cn: 'www.example.com', o: 'Acme', c: 'TW' },
      san: [{ type: 'dns', value: 'www.example.com' }],
    })
  })

  it('always includes serverAuth and adds clientAuth when asked', () => {
    const form = { ...emptyIssueForm(), san: 'a.example', validityDays: 30 }
    expect(selfSignedSpec(form)).toMatchObject({ validity_days: 30, eku: ['server_auth'] })
    expect(selfSignedSpec({ ...form, clientAuth: true }).eku).toEqual([
      'server_auth',
      'client_auth',
    ])
  })

  it('needs a SAN, and a validity of 1–825 days for a certificate', () => {
    const form = { ...emptyIssueForm(), san: 'a.example' }
    expect(issueFormReady({ ...form, san: '' }, false)).toBe(false)
    expect(issueFormReady(form, false)).toBe(true)
    expect(issueFormReady(form, true)).toBe(true)
    expect(issueFormReady({ ...form, validityDays: 0 }, true)).toBe(false)
    expect(issueFormReady({ ...form, validityDays: 826 }, true)).toBe(false)
    expect(issueFormReady({ ...form, validityDays: null }, true)).toBe(false)
    // A CSR has no validity: the CA decides.
    expect(issueFormReady({ ...form, validityDays: null }, false)).toBe(true)
  })

  it('starts a renewal from the current version', () => {
    const version = {
      subject_dn: 'CN=www.example.com,OU=Web,O=Example\\, Inc.,C=TW',
      san: [
        { type: 'dns', value: 'www.example.com' },
        { type: 'ip', value: '192.0.2.1' },
        { type: 'email', value: 'a@example.com' },
      ],
    } as CertVersion
    const form = issueFormFrom(version)
    expect(form).toMatchObject({
      cn: 'www.example.com',
      o: 'Example, Inc.',
      ou: 'Web',
      c: 'TW',
      l: '',
      san: 'www.example.com\n192.0.2.1',
    })
    expect(issueFormFrom(null)).toEqual(emptyIssueForm())
  })
})
