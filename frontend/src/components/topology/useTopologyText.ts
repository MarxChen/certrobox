import { useI18n } from 'vue-i18n'

import type { StatusLevel } from '@/components/status'
import { SERVER_SSL, directPlace, isDirect } from '@/composables/directServices'
import { servedThrough, serverText } from '@/composables/targets'
import { confirmedByCheck, type ServiceRow, type TopologyNode } from '@/composables/topology'
import { useLabels } from '@/composables/useLabels'
import { usePushLabels } from '@/composables/usePushLabels'
import { BY_VIRTUAL_SERVER, vdomsOf } from '@/composables/virtualServers'

/** What a device shows for the worst level of its services (W4-Q4 A). */
const TARGET_LABEL: Record<StatusLevel, string> = {
  valid: 'normal',
  soon: 'outdated',
  urgent: 'pending',
  expired: 'rolledBack',
  critical: 'abnormal',
  running: 'pushing',
  unknown: 'notPushed',
}

/** mm/dd HH:mm in local time: short enough for a card line (the year is rarely in doubt for a
 * device read; the target page shows the full time). */
export function shortTime(iso: string): string {
  const d = new Date(iso)
  if (Number.isNaN(d.getTime())) return iso
  const pad = (n: number) => String(n).padStart(2, '0')
  return `${pad(d.getMonth() + 1)}/${pad(d.getDate())} ${pad(d.getHours())}:${pad(d.getMinutes())}`
}

type Translate = (key: string, values?: Record<string, unknown>) => string

/** What the rows of a service card share: target, service, place and its last read. */
const bindingOf = (node: TopologyNode) => node.rows?.[0]?.binding

/**
 * SNI and FortiADC cards only: which server policies use the SNI configuration, or whether any
 * virtual server uses the certificate group (M5 WP-4; the title names them), from the target's
 * last device read with its time (M5 WP-2e). `warn` when none does: the certificate then serves
 * nobody. Null when there is nothing to show (another card or service, never read, scope not in
 * the read).
 */
export function serviceUsage(
  node: TopologyNode,
  t: Translate,
): { text: string; warn: boolean } | null {
  const b = bindingOf(node)
  const through = servedThrough(b?.service)
  if (node.kind !== 'service' || !through || !b?.usage) return null
  const names = b.usage.used_by
  const time = shortTime(b.usage.read_at)
  if (names.length > 0 && through.usedBy === null) {
    return { text: t('topology.node.lastRead', { time }), warn: false }
  }
  const text = names.length
    ? t(`topology.node.${through.usedBy}`, {
        names: (isDirect(b.service) ? names.map(serverText) : names).join(', '),
      })
    : t(`topology.node.${through.unused}`)
  return { text: t('topology.node.readAt', { text, time }), warn: names.length === 0 }
}

/** FortiADC cards list their certificates (M5 WP-4q), the other cards are about one. */
const byServer = (node: TopologyNode) =>
  node.kind === 'service' && bindingOf(node)?.service === BY_VIRTUAL_SERVER

/**
 * FortiADC cards only, whose title is the virtual server (M5 WP-4j): the certificate group, and
 * the VDOM when the title does not tell it. Empty for the other cards.
 */
export function groupLines(node: TopologyNode, t: Translate): string[] {
  const row = node.rows?.[0]
  if (!byServer(node) || !row) return []
  const [vdom] = row.server ? [] : vdomsOf(row.binding)
  return [
    t('topology.node.group', { name: String(row.binding.scope.group ?? '') }),
    ...(vdom === undefined ? [] : [t('topology.node.vdom', { name: vdom })]),
  ]
}

/**
 * FortiADC cards only (M5 WP-4q, named by the owner in WP-4q2): `multi_cert` when the certificate
 * group has several certificates, of which the device picks one by the domain the client asks
 * for; `sni` when the client SSL profile turns away clients that ask for none ("Client SNI
 * Required"), like the SNI column of the binding list.
 */
export function sniTags(node: TopologyNode): ('multi_cert' | 'sni')[] {
  const rows = node.rows ?? []
  if (!byServer(node)) return []
  const certificates = Math.max(rows.length, ...rows.map((r) => r.binding.usage?.certificates ?? 1))
  return [
    ...(certificates > 1 ? (['multi_cert'] as const) : []),
    ...(rows.some((r) => r.server?.clientSni) ? (['sni'] as const) : []),
  ]
}

/** The texts of a topology node, shared by the canvas cards and the list beside it. */
export function useTopologyText() {
  const { t } = useI18n()
  const labels = useLabels()
  const push = usePushLabels()

  function certificateName(node: TopologyNode): string {
    return node.certificate?.name ?? node.certificateName ?? ''
  }

  function lastPush({ binding, check }: ServiceRow): string {
    const job = binding.last_job
    if (!job) return t('topology.node.notPushed')
    if (confirmedByCheck(binding, check)) return t('topology.node.confirmedByCheck')
    if (job.status !== 'done') return push.status(job.status)
    return job.outcome ? push.result(job) : t('common.none')
  }

  function versionText({ versionState }: ServiceRow): string {
    return versionState ? t(`impact.states.${versionState}`) : t('common.none')
  }

  const checkText = ({ binding, check }: ServiceRow) =>
    binding.service === SERVER_SSL
      ? t('bindings.direct.notApplicable')
      : t(`bindings.checkStates.${check.check_state}`)

  /** Which version the device has, and the SSL Check. */
  const stateText = (row: ServiceRow) =>
    t('topology.node.serviceMeta', { version: versionText(row), check: checkText(row) })

  return {
    certificateName,
    lastPush,
    versionText,
    checkText,
    title(node: TopologyNode): string {
      if (node.kind === 'certificate') return certificateName(node)
      if (node.kind === 'target') return node.target?.name ?? ''
      // Service cards: the device name sits in the head row (deviceName), the title is the
      // service with its scope in the short form (M5 WP-2e).
      const row = node.rows?.[0]
      if (!row) return ''
      const { service, scope } = row.binding
      if (isDirect(service)) {
        const where = directPlace(row.binding)
        return where ? `${push.service(service)}: ${where}` : push.service(service)
      }
      if (!byServer(node)) return push.scopedShort(service, scope)
      // FortiADC: its virtual server, or the service alone when none is known.
      return row.server
        ? `${push.service(service)}: ${serverText(row.server.id)}`
        : push.service(service)
    },
    group: (node: TopologyNode) => groupLines(node, t),
    /** "Multi-Cert", "SNI" (sniTags). */
    tags: (node: TopologyNode) => sniTags(node).map((tag) => t(`topology.node.tags.${tag}`)),
    /** The certificates of a FortiADC card, each with its last push (with a link to it when the
     * card's title has none) and its SSL Check (M5 WP-4q). Null for the other cards. */
    certificates(node: TopologyNode) {
      if (!byServer(node)) return null
      return (node.rows ?? []).map((row) => ({
        key: row.key,
        name: [
          t('topology.node.boundCertificate', { name: row.binding.certificate_name }),
          ...(row.binding.usage?.is_default ? [t('bindings.virtualServer.default')] : []),
        ].join(' · '),
        push: lastPush(row),
        jobId: node.linkId === null ? (row.binding.last_job?.id ?? null) : null,
        state: stateText(row),
      }))
    },
    /** The device a service card belongs to, shown after the plug icon; '' for other cards. */
    deviceName(node: TopologyNode): string {
      return node.kind === 'service' ? (bindingOf(node)?.target_name ?? '') : ''
    },
    usage(node: TopologyNode): { text: string; warn: boolean } | null {
      return serviceUsage(node, t)
    },
    badge(node: TopologyNode): string {
      if (node.kind === 'certificate') {
        return node.certificate
          ? t(`certs.status.${node.certificate.expiry_status}`)
          : t('topology.node.noPermissionShort')
      }
      if (node.kind === 'service') {
        // The worst of its certificates, like the card's colour.
        const worst = node.rows?.find((row) => row.level === node.level)
        if (!worst) return ''
        // What is wrong: the SSL Check (M5 WP-4q2), or the push.
        return worst.level === worst.pushLevel
          ? lastPush(worst)
          : t('topology.node.checkBadge', { check: checkText(worst) })
      }
      return t(`topology.node.${TARGET_LABEL[node.level]}`)
    },
    caption(node: TopologyNode): string {
      if (node.kind === 'certificate') {
        const cert = node.certificate
        if (!cert) return t('topology.node.noPermission')
        const version = cert.current_version
        if (!version) return t('topology.node.noVersion')
        return t('topology.node.certificateMeta', {
          no: version.version_no,
          date: labels.date(version.not_after),
        })
      }
      if (node.kind === 'target') {
        const target = node.target
        if (!target) return ''
        return [push.kind(target.kind), node.siteName, target.host].filter(Boolean).join(' · ')
      }
      // A FortiADC card says it for each certificate.
      const row = byServer(node) ? undefined : node.rows?.[0]
      return row ? stateText(row) : ''
    },
    countdown(node: TopologyNode): string | null {
      const cert = node.certificate
      if (node.kind !== 'certificate' || !cert || cert.days_remaining === null) return null
      if (cert.days_remaining < 0) return t('topology.node.expiredDays', { n: -cert.days_remaining })
      return t('topology.node.countdown', { n: cert.days_remaining })
    },
  }
}
