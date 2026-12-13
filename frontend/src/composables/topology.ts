/**
 * Certificate topology (UI v2 WP-4, docs/ui/components/TopologyCanvas.md): the canvas laid out
 * from the API's view, without a layout library. Three columns left to right; from a
 * certificate: certificate → bound services → target devices, from a device the other way round.
 * Node positions are computed here and never stored.
 *
 * Status (W4-Q4 A): a certificate shows its expiry status; a service its last push result
 * (M4-Q06 levels, "not pushed" grey); a device the worst level of its services, or "pushing"
 * while a job holds its lock. The SSL Check state is part of the service's caption only.
 */

import type { Certificate } from '@/api/certificates'
import type { CertificateTopology, TargetTopology, TopologyBinding } from '@/api/topology'
import type { Target } from '@/api/targets'
import type { StatusLevel } from '@/components/status'

import { EXPIRY_BADGE } from './certificateList'
import { bindingState, jobLevel, type BindingState } from './pushJobs'

export type TopologyView = 'certificate' | 'target'
export type TopologyKind = 'certificate' | 'service' | 'target'

/** Node card width and spacing on the canvas (DS: 300px cards). */
export const NODE_WIDTH = 300
export const COLUMN_GAP = 120
export const ROW_GAP = 24
/** Estimated card heights for the layout (the certificate card has a countdown line). */
export const NODE_HEIGHT: Record<TopologyKind, number> = {
  certificate: 132,
  service: 104,
  target: 104,
}
/** Space above each column for its title pill. */
export const TITLE_SPACE = 40
/** "Fit to view" leaves the bottom free for the zoom controls (left) and the minimap (right). */
export const FIT_PADDING = { top: '32px', bottom: '140px', x: '32px' } as const

/** What a node shows; the page turns it into text (no strings here). */
export interface TopologyNode {
  id: string
  kind: TopologyKind
  column: number
  x: number
  y: number
  level: StatusLevel
  /** Object id for the detail link (certificate, push job or target); null = no link. */
  linkId: string | null
  certificate?: Certificate | null
  /** A certificate the caller cannot read: its name only. */
  certificateName?: string
  binding?: TopologyBinding
  versionState?: BindingState | null
  target?: Target
  siteName?: string
}

export interface TopologyEdge {
  id: string
  source: string
  target: string
  /** The service's level: failed and rolled back paths take the status color. */
  level: StatusLevel
}

export interface TopologyColumn {
  kind: TopologyKind
  count: number
  x: number
  y: number
}

export interface TopologyGraph {
  columns: TopologyColumn[]
  nodes: TopologyNode[]
  edges: TopologyEdge[]
}

/** Worst first: a device shows the worst level among its services. */
const SEVERITY: readonly StatusLevel[] = [
  'critical',
  'expired',
  'urgent',
  'running',
  'unknown',
  'soon',
  'valid',
]

export function worstLevel(levels: readonly StatusLevel[]): StatusLevel {
  for (const level of SEVERITY) if (levels.includes(level)) return level
  return 'unknown'
}

/** A service's level: its last push job, or grey when it was never pushed. */
export function serviceLevel(binding: TopologyBinding): StatusLevel {
  return binding.last_job ? jobLevel(binding.last_job) : 'unknown'
}

export function certificateLevel(certificate: Certificate | null): StatusLevel {
  return certificate ? EXPIRY_BADGE[certificate.expiry_status] : 'unknown'
}

export function targetLevel(target: Target, services: readonly TopologyBinding[]): StatusLevel {
  if (target.locked_at !== null) return 'running'
  return worstLevel(services.map(serviceLevel))
}

const nodeId = {
  certificate: (id: string) => `certificate:${id}`,
  service: (id: string) => `service:${id}`,
  target: (id: string) => `target:${id}`,
}

interface Placed {
  kind: TopologyKind
  nodes: Omit<TopologyNode, 'column' | 'x' | 'y'>[]
}

/** Columns left to right, each stacked from the top and centred on the tallest column. */
function place(columns: readonly Placed[]): { columns: TopologyColumn[]; nodes: TopologyNode[] } {
  const heights = columns.map(
    (c) => c.nodes.length * NODE_HEIGHT[c.kind] + Math.max(0, c.nodes.length - 1) * ROW_GAP,
  )
  const tallest = Math.max(0, ...heights)
  const outColumns: TopologyColumn[] = []
  const outNodes: TopologyNode[] = []
  columns.forEach((column, index) => {
    const x = index * (NODE_WIDTH + COLUMN_GAP)
    const top = TITLE_SPACE + (tallest - (heights[index] ?? 0)) / 2
    outColumns.push({ kind: column.kind, count: column.nodes.length, x, y: top - TITLE_SPACE })
    column.nodes.forEach((node, row) => {
      outNodes.push({
        ...node,
        column: index,
        x,
        y: top + row * (NODE_HEIGHT[column.kind] + ROW_GAP),
      })
    })
  })
  return { columns: outColumns, nodes: outNodes }
}

function siteNames(sites: readonly { id: string; name: string }[]): Map<string, string> {
  return new Map(sites.map((s) => [s.id, s.name]))
}

/** From a certificate: certificate → services (by target name, service) → targets. */
export function certificateGraph(data: CertificateTopology): TopologyGraph {
  const sites = siteNames(data.sites)
  const certificate = data.certificate
  const currentVersion = certificate.current_version?.id ?? null
  const targets = new Map(data.targets.map((t) => [t.id, t]))
  const byTarget = new Map<string, TopologyBinding[]>()
  for (const binding of data.bindings) {
    const list = byTarget.get(binding.target_id) ?? []
    list.push(binding)
    byTarget.set(binding.target_id, list)
  }
  // Targets in the order their first service appears, so lines cross as little as possible.
  const targetOrder = [...byTarget.keys()].filter((id) => targets.has(id))

  const { columns, nodes } = place([
    {
      kind: 'certificate',
      nodes: [
        {
          id: nodeId.certificate(certificate.id),
          kind: 'certificate',
          level: certificateLevel(certificate),
          linkId: certificate.id,
          certificate,
        },
      ],
    },
    {
      kind: 'service',
      nodes: data.bindings.map((binding) => ({
        id: nodeId.service(binding.id),
        kind: 'service' as const,
        level: serviceLevel(binding),
        linkId: binding.last_job?.id ?? null,
        binding,
        versionState: bindingState(binding, currentVersion),
      })),
    },
    {
      kind: 'target',
      nodes: targetOrder.map((id) => {
        const target = targets.get(id) as Target
        return {
          id: nodeId.target(id),
          kind: 'target' as const,
          level: targetLevel(target, byTarget.get(id) ?? []),
          linkId: id,
          target,
          siteName: sites.get(target.site_id) ?? '',
        }
      }),
    },
  ])
  const edges: TopologyEdge[] = []
  for (const binding of data.bindings) {
    const level = serviceLevel(binding)
    edges.push({
      id: `e:${certificate.id}:${binding.id}`,
      source: nodeId.certificate(certificate.id),
      target: nodeId.service(binding.id),
      level,
    })
    if (targets.has(binding.target_id)) {
      edges.push({
        id: `e:${binding.id}:${binding.target_id}`,
        source: nodeId.service(binding.id),
        target: nodeId.target(binding.target_id),
        level,
      })
    }
  }
  return { columns, nodes, edges }
}

/** From a device: target → services (by service) → certificates. */
export function targetGraph(data: TargetTopology): TopologyGraph {
  const sites = siteNames(data.sites)
  const target = data.target
  const readable = new Map(data.certificates.map((c) => [c.id, c]))
  const bindings = [...data.bindings].sort((a, b) => a.service.localeCompare(b.service))
  const certOrder: string[] = []
  for (const binding of bindings) {
    if (!certOrder.includes(binding.certificate_id)) certOrder.push(binding.certificate_id)
  }

  const { columns, nodes } = place([
    {
      kind: 'target',
      nodes: [
        {
          id: nodeId.target(target.id),
          kind: 'target',
          level: targetLevel(target, bindings),
          linkId: target.id,
          target,
          siteName: sites.get(target.site_id) ?? '',
        },
      ],
    },
    {
      kind: 'service',
      nodes: bindings.map((binding) => {
        const certificate = readable.get(binding.certificate_id) ?? null
        return {
          id: nodeId.service(binding.id),
          kind: 'service' as const,
          level: serviceLevel(binding),
          linkId: binding.last_job?.id ?? null,
          binding,
          versionState: certificate
            ? bindingState(binding, certificate.current_version?.id ?? null)
            : null,
        }
      }),
    },
    {
      kind: 'certificate',
      nodes: certOrder.map((id) => {
        const certificate = readable.get(id) ?? null
        const name = bindings.find((b) => b.certificate_id === id)?.certificate_name ?? ''
        return {
          id: nodeId.certificate(id),
          kind: 'certificate' as const,
          level: certificateLevel(certificate),
          linkId: certificate ? id : null,
          certificate,
          certificateName: name,
        }
      }),
    },
  ])
  const edges: TopologyEdge[] = []
  for (const binding of bindings) {
    const level = serviceLevel(binding)
    edges.push(
      {
        id: `e:${target.id}:${binding.id}`,
        source: nodeId.target(target.id),
        target: nodeId.service(binding.id),
        level,
      },
      {
        id: `e:${binding.id}:${binding.certificate_id}`,
        source: nodeId.service(binding.id),
        target: nodeId.certificate(binding.certificate_id),
        level,
      },
    )
  }
  return { columns, nodes, edges }
}

/** The URL query that opens a view: `?certificate=<id>` or `?target=<id>`; `?view=target`
 * is the device view before a device is picked. */
export function viewFromQuery(query: Record<string, unknown>): {
  view: TopologyView
  id: string | null
} {
  const pick = (value: unknown) => (typeof value === 'string' && value !== '' ? value : null)
  const target = pick(query.target)
  if (target) return { view: 'target', id: target }
  const certificate = pick(query.certificate)
  if (certificate) return { view: 'certificate', id: certificate }
  return { view: query.view === 'target' ? 'target' : 'certificate', id: null }
}

/** The minimap appears only when there are more cards than this (owner request 2026-12-13). */
export const MINIMAP_MIN_CARDS = 10

/** Whether the canvas shows its minimap: a small graph fits on screen and does not need it. */
export function showMinimap(graph: TopologyGraph): boolean {
  return graph.nodes.length > MINIMAP_MIN_CARDS
}

/** Edge stroke class: failed and rolled back paths in their status color. */
export function edgeClass(level: StatusLevel): string {
  if (level === 'critical') return 'crx-canvas__edge crx-canvas__edge--failed'
  if (level === 'expired') return 'crx-canvas__edge crx-canvas__edge--rolled-back'
  return 'crx-canvas__edge'
}
