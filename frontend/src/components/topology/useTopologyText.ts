import { useI18n } from 'vue-i18n'

import type { StatusLevel } from '@/components/status'
import type { TopologyNode } from '@/composables/topology'
import { useLabels } from '@/composables/useLabels'
import { usePushLabels } from '@/composables/usePushLabels'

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
    if (job.status !== 'done') return push.status(job.status)
    return job.outcome ? push.outcome(job.outcome) : t('common.none')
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
      const b = node.binding
      return b ? `${b.target_name} · ${push.scoped(b.service, b.scope)}` : ''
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
