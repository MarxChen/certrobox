import { useI18n } from 'vue-i18n'

import type { StatusLevel } from '@/components/status'
import { servedThrough, serverText } from '@/composables/targets'
import { confirmedByCheck, type TopologyNode } from '@/composables/topology'
import { useLabels } from '@/composables/useLabels'
import { usePushLabels } from '@/composables/usePushLabels'
import { BY_VIRTUAL_SERVER, serversOf, vdomsOf } from '@/composables/virtualServers'

/** What a device shows for the worst level of its services (W4-Q4 A). */
const TARGET_LABEL: Record<StatusLevel, string> = {
  valid: 'normal',
  soon: 'normal',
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
  const b = node.binding
  const through = servedThrough(b?.service)
  if (node.kind !== 'service' || !through || !b?.usage) return null
  const names = b.usage.used_by
  const time = shortTime(b.usage.read_at)
  if (names.length > 0 && through.usedBy === null) {
    return { text: t('topology.node.lastRead', { time }), warn: false }
  }
  const text = names.length
    ? t(`topology.node.${through.usedBy}`, { names: names.join(', ') })
    : t(`topology.node.${through.unused}`)
  return { text: t('topology.node.readAt', { text, time }), warn: names.length === 0 }
}

/**
 * FortiADC cards only, whose title is the virtual servers (M5 WP-4j): the certificate group, the
 * bound certificate, which tells the bindings of one group (SNI) apart (M5 WP-4d), and the VDOM
 * when the title does not tell it. Null for the other cards.
 */
export function groupLines(node: TopologyNode, t: Translate): string[] | null {
  const b = node.binding
  if (node.kind !== 'service' || b?.service !== BY_VIRTUAL_SERVER) return null
  const [vdom] = serversOf(b).length > 0 ? [] : vdomsOf(b)
  return [
    t('topology.node.group', { name: String(b.scope.group ?? '') }),
    t('topology.node.boundCertificate', { name: b.certificate_name }),
    ...(vdom === undefined ? [] : [t('topology.node.vdom', { name: vdom })]),
  ]
}

/** A card's title names this many virtual servers; the target's page lists all of them. */
const TITLE_SERVERS = 3

/** A FortiADC card's title: "Virtual server: www-vs (root), www-vs (vd1)", or the service alone
 * when the device has not been read. */
export function serverTitle(service: string, usedBy: readonly string[]): string {
  if (usedBy.length === 0) return service
  const more = usedBy.length - TITLE_SERVERS
  const names = usedBy.slice(0, TITLE_SERVERS).map(serverText).join(', ')
  return `${service}: ${names}${more > 0 ? ` +${more}` : ''}`
}

/** The texts of a topology node, shared by the canvas cards and the list beside it. */
export function useTopologyText() {
  const { t } = useI18n()
  const labels = useLabels()
  const push = usePushLabels()

  function certificateName(node: TopologyNode): string {
    return node.certificate?.name ?? node.certificateName ?? ''
  }

  function lastPush(node: TopologyNode): string {
    const job = node.binding?.last_job
    if (!job) return t('topology.node.notPushed')
    if (node.binding && confirmedByCheck(node.binding)) return t('topology.node.confirmedByCheck')
    if (job.status !== 'done') return push.status(job.status)
    return job.outcome ? push.result(job) : t('common.none')
  }

  function versionText(node: TopologyNode): string {
    return node.versionState ? t(`impact.states.${node.versionState}`) : t('common.none')
  }

  function checkText(node: TopologyNode): string {
    const state = node.binding?.check_state
    return state ? t(`bindings.checkStates.${state}`) : t('common.none')
  }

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
      const b = node.binding
      if (!b) return ''
      return b.service === BY_VIRTUAL_SERVER
        ? serverTitle(push.service(b.service), b.usage?.used_by ?? [])
        : push.scopedShort(b.service, b.scope)
    },
    group: (node: TopologyNode) => groupLines(node, t) ?? [],
    /** The device a service card belongs to, shown after the plug icon; '' for other cards. */
    deviceName(node: TopologyNode): string {
      return node.kind === 'service' ? (node.binding?.target_name ?? '') : ''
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
      if (node.kind === 'service') return lastPush(node)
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
      return t('topology.node.serviceMeta', {
        version: versionText(node),
        check: checkText(node),
      })
    },
    countdown(node: TopologyNode): string | null {
      const cert = node.certificate
      if (node.kind !== 'certificate' || !cert || cert.days_remaining === null) return null
      if (cert.days_remaining < 0) return t('topology.node.expiredDays', { n: -cert.days_remaining })
      return t('topology.node.countdown', { n: cert.days_remaining })
    },
  }
}
