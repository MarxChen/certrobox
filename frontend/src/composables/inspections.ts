/**
 * Display logic of the inspection pages (M3 WP-6a), kept out of the views so it can be tested
 * without mounting them: badges, the sent-certificates table, the chain graph's layers, the
 * platforms' paths, finding texts and polling.
 */
import { getCurrentInstance, onBeforeUnmount, ref, type Ref } from 'vue'

import type { ChainEntry } from '@/api/certificates'
import type {
  AddressReport,
  CertInfo,
  ChainSource,
  CheckFinding,
  Inspection,
  InspectionDetail,
  InspectionReport,
  InspectionStatus,
  PlatformResult,
  RevocationResult,
  SentRole,
  Severity,
  Verdict,
} from '@/api/inspections'
import type { StatusLevel } from '@/components/status'

// --- badges ---------------------------------------------------------------------------------

/** Green / yellow / red (02 section 5.4 item 1). */
export const VERDICT_BADGE: Readonly<Record<Verdict, StatusLevel>> = {
  ok: 'valid',
  warning: 'soon',
  error: 'critical',
}

export const SEVERITY_BADGE: Readonly<Record<Severity, StatusLevel>> = {
  error: 'critical',
  warning: 'soon',
  info: 'unknown',
}

const SEVERITY_RANK: Readonly<Record<Severity, number>> = { error: 0, warning: 1, info: 2 }

export interface ResultBadge {
  level: StatusLevel
  /** i18n key below `inspection`. */
  key: string
}

/** One badge for a result: its status while pending or failed, else its verdict. */
export function resultBadge(item: Pick<Inspection, 'status' | 'verdict'>): ResultBadge {
  if (item.status === 'queued' || item.status === 'running') {
    return { level: 'running', key: `statuses.${item.status}` }
  }
  if (item.status === 'failed' || item.verdict === null) {
    return { level: 'critical', key: 'statuses.failed' }
  }
  return { level: VERDICT_BADGE[item.verdict], key: `verdicts.${item.verdict}` }
}

export function isPending(status: InspectionStatus): boolean {
  return status === 'queued' || status === 'running'
}

export function anyPending(items: readonly Pick<Inspection, 'status'>[]): boolean {
  return items.some((item) => isPending(item.status))
}

export function worstSeverity(findings: readonly CheckFinding[]): Severity | null {
  let worst: Severity | null = null
  for (const f of findings) {
    if (worst === null || SEVERITY_RANK[f.severity] < SEVERITY_RANK[worst]) worst = f.severity
  }
  return worst
}

/** Errors first, then warnings, then information; the order within a level is kept. */
export function sortFindings(findings: readonly CheckFinding[]): CheckFinding[] {
  return [...findings].sort((a, b) => SEVERITY_RANK[a.severity] - SEVERITY_RANK[b.severity])
}

// --- input ----------------------------------------------------------------------------------

/** One target per line; blank lines and surrounding spaces are dropped. */
export function parseTargets(text: string): string[] {
  return text
    .split(/\r?\n/)
    .map((line) => line.trim())
    .filter((line) => line !== '')
}

// --- certificates ---------------------------------------------------------------------------

export function certIndex(address: AddressReport): Map<string, CertInfo> {
  return new Map(address.certificates.map((c) => [c.sha256, c]))
}

/**
 * The CN of an RFC 4514 name ("CN=www.example.com,O=Example"), else the whole name. Escaped
 * commas ("\,") stay inside the value.
 */
export function commonName(name: string): string {
  for (const part of name.split(/(?<!\\),/)) {
    const [key, ...rest] = part.split('=')
    if (key?.trim().toUpperCase() === 'CN' && rest.length) return rest.join('=').replace(/\\,/g, ',')
  }
  return name
}

/** PEM of a certificate from its base64 DER, 64 characters a line. */
export function pemOf(derB64: string): string {
  const lines = derB64.match(/.{1,64}/g) ?? []
  return ['-----BEGIN CERTIFICATE-----', ...lines, '-----END CERTIFICATE-----', ''].join('\n')
}

/** A certificate's short name for texts and paths: its CN, else the start of its fingerprint. */
export function certName(index: ReadonlyMap<string, CertInfo>, sha256: string): string {
  const cert = index.get(sha256)
  return cert ? commonName(cert.subject) : `${sha256.slice(0, 16)}…`
}

/**
 * An intermediate that has a self-signed twin (same subject, another certificate) in the
 * report: a cross certificate, the bridge from one root to another.
 */
function isCross(cert: CertInfo, all: readonly CertInfo[]): boolean {
  return (
    !cert.self_signed &&
    all.some((other) => other.self_signed && other.sha256 !== cert.sha256 && other.subject === cert.subject)
  )
}

// --- the chain graph ------------------------------------------------------------------------

export type LayerKind = 'leaf' | 'intermediate' | 'cross' | 'root'

export interface ChainLayer {
  /** 1 is the website certificate at the top. */
  level: number
  sha256: string
  cert: CertInfo | null
  kind: LayerKind
  source: ChainSource
  findings: CheckFinding[]
  worst: Severity | null
  revocation: RevocationResult | null
}

/** The expected chain, top (leaf) to bottom (root), with each certificate's findings. */
export function chainLayers(address: AddressReport): ChainLayer[] {
  const index = certIndex(address)
  return address.expected_chain.map((entry, i) => {
    const cert = index.get(entry.sha256) ?? null
    const findings = address.findings.filter((f) => f.sha256 === entry.sha256)
    let kind: LayerKind = entry.role
    if (entry.role === 'intermediate' && cert && isCross(cert, address.certificates)) kind = 'cross'
    return {
      level: i + 1,
      sha256: entry.sha256,
      cert,
      kind,
      source: entry.source,
      findings: sortFindings(findings),
      worst: worstSeverity(findings),
      revocation: address.revocation.find((r) => r.sha256 === entry.sha256) ?? null,
    }
  })
}

/**
 * A version's stored chain (leaf, then intermediates; the root is never stored) as layers of
 * the chain graph (WP-6b). There is no judgement: `cert` carries the names and dates only, and
 * the certificate page shows its own details.
 */
export function storedLayers(chain: readonly ChainEntry[]): ChainLayer[] {
  return chain.map((entry, i) => ({
    level: i + 1,
    sha256: entry.fingerprint_sha256,
    cert: {
      sha256: entry.fingerprint_sha256,
      der_b64: '',
      subject: entry.subject_dn,
      issuer: entry.issuer_dn,
      serial: entry.serial_number,
      not_before: entry.not_before,
      not_after: entry.not_after,
      key: '',
      signature_hash: '',
      is_ca: entry.kind !== 'leaf',
      self_signed: entry.self_signed,
      san_dns: [],
      san_ip: [],
    },
    kind: entry.kind === 'intermediate' && entry.self_signed ? 'root' : entry.kind,
    source: 'sent',
    findings: [],
    worst: null,
    revocation: null,
  }))
}

// --- what the server sent -------------------------------------------------------------------

export interface SentRow {
  position: number
  /** Where it belongs in the expected chain; null when not on it. */
  expected: number | null
  /** The position differs from where it belongs. */
  moved: boolean
  sha256: string
  cert: CertInfo | null
  role: SentRole
  findings: CheckFinding[]
  worst: Severity | null
}

export function sentRows(address: AddressReport): SentRow[] {
  const index = certIndex(address)
  return address.sent.map((entry) => {
    const findings = address.findings.filter((f) => f.sha256 === entry.sha256)
    return {
      position: entry.position,
      expected: entry.expected_position,
      moved: entry.expected_position !== null && entry.expected_position !== entry.position,
      sha256: entry.sha256,
      cert: index.get(entry.sha256) ?? null,
      role: entry.role,
      findings: sortFindings(findings),
      worst: worstSeverity(findings),
    }
  })
}

// --- platforms ------------------------------------------------------------------------------

export interface PlatformPath {
  result: PlatformResult
  /** Short names along the path, leaf first. */
  names: string[]
}

export function platformPaths(address: AddressReport): PlatformPath[] {
  const index = certIndex(address)
  return address.platforms.map((result) => ({
    result,
    names: result.path.map((sha) => certName(index, sha)),
  }))
}

/** Whether every platform that was checked trusts the leaf ("✓" on the banner). */
export function platformMark(result: PlatformResult): '✓' | '✗' | '–' {
  if (result.result === 'trusted') return '✓'
  if (result.result === 'untrusted') return '✗'
  return '–'
}

/**
 * One badge per platform for the banner: trusted only when every address with a result says
 * so, untrusted when any does.
 */
export function bannerPlatforms(report: InspectionReport): PlatformResult[] {
  const merged = new Map<string, PlatformResult>()
  for (const address of report.addresses) {
    for (const p of address.platforms) {
      const seen = merged.get(p.platform)
      if (!seen || seen.result === 'not_checked' || (p.result === 'untrusted' && seen.result === 'trusted')) {
        merged.set(p.platform, p)
      }
    }
  }
  return [...merged.values()]
}

// --- findings -------------------------------------------------------------------------------

/** Findings of the target as a whole and of one address, errors first. */
export function addressFindings(report: InspectionReport, address: AddressReport): CheckFinding[] {
  return sortFindings([...report.findings, ...address.findings])
}

const DATE_KEYS = new Set(['not_after', 'not_before', 'revoked_at'])

export interface FindingFormat {
  certName: (sha256: string) => string
  date: (iso: string) => string
  list: (items: string[]) => string
  /** Translated name of a platform code in a list ("microsoft" → "Microsoft（Windows）"). */
  platform: (code: string) => string
}

/** i18n parameters of a finding: its detail, plus `cert` (the certificate's short name). */
export function findingParams(
  finding: CheckFinding,
  format: FindingFormat,
): Record<string, string | number> {
  const params: Record<string, string | number> = {}
  for (const [key, value] of Object.entries(finding.detail)) {
    if (value === null || typeof value === 'boolean') continue
    if (Array.isArray(value)) {
      params[key] = format.list(key === 'platforms' ? value.map(format.platform) : value)
    } else if (typeof value === 'string' && DATE_KEYS.has(key)) {
      params[key] = format.date(value)
    } else {
      params[key] = value
    }
  }
  if (finding.sha256) params.cert = format.certName(finding.sha256)
  return params
}

// --- addresses ------------------------------------------------------------------------------

/** Whether the address came from a connection (online inspections), not from a file. */
export function hasProbe(address: AddressReport): boolean {
  return address.ip !== null
}

/** The address to show first: the first with a chain, else the first. */
export function firstAddress(report: InspectionReport): number {
  const i = report.addresses.findIndex((a) => a.expected_chain.length > 0)
  return i < 0 ? 0 : i
}

export function leafOf(address: AddressReport): string | null {
  return address.expected_chain[0]?.sha256 ?? address.sent.find((s) => s.role === 'leaf')?.sha256 ?? null
}

// --- export ---------------------------------------------------------------------------------

/** "inspection-www.example.com-20261207.json"; files and versions use the kind. */
export function reportFileName(detail: Pick<InspectionDetail, 'kind' | 'report' | 'created_at'>): string {
  const host = detail.report?.host ?? detail.kind
  const day = detail.created_at.slice(0, 10).replaceAll('-', '')
  return `inspection-${host.replace(/[^A-Za-z0-9.-]/g, '_')}-${day}.json`
}

/** The whole result as a JSON file, for the customer's records (M3-Q08). */
export function exportJson(detail: InspectionDetail): void {
  const blob = new Blob([JSON.stringify(detail, null, 2)], { type: 'application/json' })
  const url = URL.createObjectURL(blob)
  const link = document.createElement('a')
  link.href = url
  link.download = reportFileName(detail)
  document.body.appendChild(link)
  link.click()
  link.remove()
  setTimeout(() => URL.revokeObjectURL(url), 10_000)
}

// --- polling --------------------------------------------------------------------------------

export const POLL_MS = 2000
/** The result page stops refreshing by itself after this long (M3-Q27). */
export const RESULT_POLL_LIMIT_MS = 180_000

export interface Poller {
  /** Run `step` now and then every interval while it returns true. */
  start: () => void
  stop: () => void
  /** The time limit was reached while `step` still wanted more. */
  expired: Ref<boolean>
}

/**
 * Repeats `step` every `intervalMs` while it resolves to true (something is still pending),
 * up to `limitMs` after `start`. Stops when the component unmounts.
 */
export function usePoller(
  step: () => Promise<boolean>,
  intervalMs = POLL_MS,
  limitMs: number | null = null,
): Poller {
  const expired = ref(false)
  let timer: ReturnType<typeof setTimeout> | null = null
  let startedAt = 0
  let generation = 0

  function stop(): void {
    generation += 1
    if (timer !== null) clearTimeout(timer)
    timer = null
  }

  async function run(current: number): Promise<void> {
    const more = await step()
    if (current !== generation) return
    if (!more) return
    if (limitMs !== null && Date.now() - startedAt >= limitMs) {
      expired.value = true
      return
    }
    timer = setTimeout(() => void run(current), intervalMs)
  }

  function start(): void {
    stop()
    expired.value = false
    startedAt = Date.now()
    void run(generation)
  }

  if (getCurrentInstance()) onBeforeUnmount(stop)
  return { start, stop, expired }
}
