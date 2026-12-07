/**
 * Texts of an inspection report (M3 WP-6a): findings with their parameters, advice, and the
 * labels of codes from the API. Unknown codes are shown as they are.
 */
import { useI18n } from 'vue-i18n'

import type { CertInfo, CheckFinding } from '@/api/inspections'
import { certName, findingParams } from '@/composables/inspections'
import { useLabels } from '@/composables/useLabels'

export function useInspectionText() {
  const i18n = useI18n()
  const labels = useLabels()

  function lookup(key: string, fallback: string): string {
    return i18n.te(key) ? i18n.t(key) : fallback
  }

  const list = (items: string[]) => items.join(i18n.t('common.listSeparator'))
  const platform = (code: string) => lookup(`trustStores.platforms.${code}`, code)

  /** "192.0.2.10 <64 hex>" → "192.0.2.10 <16 hex>…" (leaf_differs). */
  function shortLeaf(item: string): string {
    const [ip, fp] = item.split(' ')
    return fp && fp.length > 16 ? `${ip} ${fp.slice(0, 16)}…` : item
  }

  function finding(f: CheckFinding, index: ReadonlyMap<string, CertInfo>): string {
    const params = findingParams(f, {
      certName: (sha) => certName(index, sha),
      date: (iso) => labels.dateTime(iso),
      list,
      platform,
    })
    const reason = f.detail.reason
    if (typeof reason === 'string') {
      params.reason =
        f.code === 'revoked'
          ? lookup(`inspection.revokedReasons.${reason}`, reason)
          : lookup(`inspection.unknownReasons.${reason}`, reason)
    } else if (f.code === 'revoked' || f.code === 'revocation_unknown') {
      params.reason = i18n.t('common.none')
    }
    if (f.code === 'revoked' && params.revoked_at === undefined) params.revoked_at = i18n.t('common.none')
    if (f.code === 'leaf_differs' && Array.isArray(f.detail.leaves)) {
      params.leaves = list(f.detail.leaves.map(shortLeaf))
    }
    if (params.cert === undefined) params.cert = ''
    const key = `inspection.findings.${f.code}`
    const text = i18n.te(key)
      ? i18n.t(key, params)
      : i18n.t('inspection.findings.unknown', { code: f.code })
    const alert = f.detail.alert
    return typeof alert === 'string' && alert ? i18n.t('inspection.withAlert', { text, alert }) : text
  }

  function advice(f: CheckFinding): string | null {
    const key = `inspection.advice.${f.code}`
    return i18n.te(key) ? i18n.t(key) : null
  }

  return {
    finding,
    advice,
    platform,
    probeResult: (code: string) => lookup(`inspection.probeResults.${code}`, code),
    failure: (code: string | null) =>
      code && i18n.te(`inspection.failures.${code}`)
        ? i18n.t(`inspection.failures.${code}`)
        : i18n.t('inspection.failures.unknown', { code: code ?? '' }),
    serverType: (type: string) =>
      type === 'unknown'
        ? i18n.t('inspection.server.unknown')
        : lookup(`inspection.server.types.${type}`, type),
    platformReason: (code: string) => lookup(`inspection.platformReasons.${code}`, code),
    policyReason: (code: string) => lookup(`inspection.policies.reasons.${code}`, code),
  }
}
