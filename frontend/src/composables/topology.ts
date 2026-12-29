/**
 * Certificate topology (UI v2 WP-4, docs/ui/components/TopologyCanvas.md): the canvas laid out
 * from the API's view, without a layout library. Three columns left to right; from a
 * certificate: certificate → bound services → target devices, from a device the other way round.
 * Node positions are computed here and never stored.
 *
 * Status (W4-Q4 A): a certificate shows its expiry status; a service its last push result
 * (M4-Q06 levels, "not pushed" grey) or its SSL Check when that is worse (M5 WP-4q2); a device
 * the worst level of its services, or "pushing" while a job holds its lock.
 *
 * With nothing picked the page shows every binding the caller can read (the overview, owner
 * request 2026-12-13), capped by the API at OVERVIEW_LIMIT bindings.
 */

import type { TopologyZoom } from '@/api/auth'
import type { Certificate } from '@/api/certificates'
import type {
  CertificateTopology,
  OverviewTopology,
  TargetTopology,
  TopologyBinding,
  TopologySite,
} from '@/api/topology'
import type { Target } from '@/api/targets'
import type { StatusLevel } from '@/components/status'

import { CHECK_LEVEL } from './bindingCheck'
import { bindingRows, type BindingRow, type RowCheck } from './bindingRows'
import { EXPIRY_BADGE } from './certificateList'
import { bindingState, jobLevel, type BindingState } from './pushJobs'

export type TopologyView = 'certificate' | 'target'
export type TopologyKind = 'certificate' | 'service' | 'target'

/**
 * Node card widths and spacing on the canvas (DS: 300px cards; service cards 400px since M5
 * WP-2d follow-up, so long service names such as "Server Policy (Server Policy name: …)" mostly
 * fit on one line and the cards stay short).
 */
export const NODE_WIDTH: Record<TopologyKind, number> = {
  certificate: 300,
  service: 400,
  target: 300,
}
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

/**
 * How the canvas opens (personal preference `topology_zoom`): fitted to the view (the default;
 * "everything" with many bindings can end up near 50%), or at the percentage the user saved with
 * "set current zoom as default" (M5 WP-2g G-1; WP-2f offered only 75% / 100%, opened from the
 * top left).
 */
export type { TopologyZoom }
/** Margin around the drawing when it is larger than the canvas (matches FIT_PADDING's sides). */
export const OPEN_MARGIN = 32
/** Zoom percentages are kept within the canvas's own limits (min-zoom 0.2, max-zoom 2). */
export const ZOOM_PERCENT = { min: 20, max: 200 } as const

export function clampPercent(value: number): number {
  return Math.min(ZOOM_PERCENT.max, Math.max(ZOOM_PERCENT.min, Math.round(value)))
}

export type DefaultZoomAction = 'current' | 'default' | 'reset'

/**
 * The "Default" menu (M5 WP-2h H-2; WP-2g had "set current" and "back to fit"):
 * - `current`: save the current zoom as the default (off when it already is).
 * - `default`: show the saved default now, changing no setting (off when a saved percentage is
 *   already shown; a "fit" default can always be applied again).
 * - `reset`: make "fit" the default again, only offered while the default is a percentage (the
 *   "fit" button fits once and changes no setting).
 */
export function defaultZoomMenu(
  saved: TopologyZoom,
  percent: number,
): { key: DefaultZoomAction; disabled: boolean }[] {
  const atDefault = saved !== 'fit' && clampPercent(saved) === percent
  const menu: { key: DefaultZoomAction; disabled: boolean }[] = [
    { key: 'current', disabled: atDefault },
    { key: 'default', disabled: atDefault },
  ]
  if (saved !== 'fit') menu.push({ key: 'reset', disabled: false })
  return menu
}

/** A drawn node's box in flow coordinates. */
export interface Box {
  x: number
  y: number
  width: number
  height: number
}

/**
 * Where to put the drawing on one axis: centred when it fits with the margins, else starting
 * OPEN_MARGIN from the edge (so the first column or the column titles are never cut off).
 */
function alignAxis(start: number, size: number, scale: number, view: number): number {
  const drawn = size * scale
  if (drawn + 2 * OPEN_MARGIN <= view) return (view - drawn) / 2 - start * scale
  return OPEN_MARGIN - start * scale
}

/**
 * The viewport for opening at a saved percentage (M5 WP-2g G-1): the drawing is centred in the
 * canvas, or starts from the top / left when it is larger. Null for "fit" or nothing drawn: the
 * caller fits the view instead.
 */
export function openingViewport(
  boxes: readonly Box[],
  zoom: TopologyZoom,
  view: { width: number; height: number },
): { x: number; y: number; zoom: number } | null {
  if (zoom === 'fit' || boxes.length === 0) return null
  const scale = clampPercent(zoom) / 100
  const left = Math.min(...boxes.map((b) => b.x))
  const top = Math.min(...boxes.map((b) => b.y))
  const right = Math.max(...boxes.map((b) => b.x + b.width))
  const bottom = Math.max(...boxes.map((b) => b.y + b.height))
  return {
    x: alignAxis(left, right - left, scale, view.width),
    y: alignAxis(top, bottom - top, scale, view.height),
    zoom: scale,
  }
}

/** One certificate of a service card, with its own push result and SSL Check: of a FortiADC
 * virtual server (M5 WP-4q), or the only one of any other binding. Also a row of the list below
 * the canvas. */
export interface ServiceRow extends BindingRow<TopologyBinding> {
  /** Of the last push and the SSL Check together (`serviceLevel`). */
  level: StatusLevel
  /** Of the last push alone; another one than `level` = the SSL Check is what is wrong. */
  pushLevel: StatusLevel
  /** Null for a certificate the caller cannot read. */
  versionState: BindingState | null
}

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
  /** A service card's certificates, never empty; several for a FortiADC virtual server with SNI
   * (M5 WP-4q). They share the target, the service and the virtual server. */
  rows?: ServiceRow[]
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
  /** Width of the column's cards (NODE_WIDTH of its kind). */
  width: number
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

/**
 * The last push wrote the certificate but could not confirm it (no SSL Check address at the
 * time), and an SSL Check made after that push found the device presenting the current version
 * (M5 WP-2f K-3). The same for a push that some virtual servers did not confirm (M5 WP-4m): the
 * binding's state is the worst of theirs, its time the oldest. The push record itself stays as it
 * was; only the topology shows it confirmed. `check` is one virtual server's own (M5 WP-4q).
 */
export function confirmedByCheck(
  binding: TopologyBinding,
  check: Pick<RowCheck, 'check_state' | 'checked_at'> = binding,
): boolean {
  const job = binding.last_job
  if (!job || job.status !== 'done') return false
  if (job.outcome !== 'written_unconfirmed' && job.outcome !== 'partly_confirmed') return false
  if (check.check_state !== 'match' || !check.checked_at || !job.finished_at) return false
  return new Date(check.checked_at).getTime() >= new Date(job.finished_at).getTime()
}

/** The level of a service's last push job, or grey when it was never pushed. */
export function pushLevel(
  binding: TopologyBinding,
  check?: Pick<RowCheck, 'check_state' | 'checked_at'>,
): StatusLevel {
  if (confirmedByCheck(binding, check)) return 'valid'
  return binding.last_job ? jobLevel(binding.last_job) : 'unknown'
}

/** Never pushed, being pushed, rolled back: the device is not expected to present the
 * certificate, so its SSL Check adds nothing to what the push says. */
const NOT_ON_DEVICE: readonly StatusLevel[] = ['unknown', 'running', 'expired']

/**
 * A service's level (M5 WP-4q2): the worse of its last push and its SSL Check, so a device that
 * presents another certificate after a successful push is not green. A check never made, or
 * without an address, does not count.
 */
export function serviceLevel(
  binding: TopologyBinding,
  check: Pick<RowCheck, 'check_state' | 'checked_at'> = binding,
): StatusLevel {
  const pushed = pushLevel(binding, check)
  const measured = CHECK_LEVEL[check.check_state]
  if (measured === 'unknown' || NOT_ON_DEVICE.includes(pushed)) return pushed
  return worstLevel([pushed, measured])
}

export function certificateLevel(certificate: Certificate | null): StatusLevel {
  return certificate ? EXPIRY_BADGE[certificate.expiry_status] : 'unknown'
}

export function targetLevel(target: Target, services: readonly TopologyBinding[]): StatusLevel {
  if (target.locked_at !== null) return 'running'
  // Per virtual server, like the cards: one that left the certificate group does not count.
  return worstLevel(bindingRows(services).map((row) => serviceLevel(row.binding, row.check)))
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

/**
 * Columns left to right, each stacked from the top with ROW_GAP between cards and centred on
 * the tallest column. `heightOf` is a card's height: measured once drawn (M5 WP-2d, F-2: a
 * long title wraps and makes a card taller), estimated before.
 */
function stack<N extends { id: string }>(
  columns: readonly { kind: TopologyKind; nodes: readonly N[] }[],
  heightOf: (node: N, kind: TopologyKind) => number,
): { columns: TopologyColumn[]; nodes: (N & Pick<TopologyNode, 'column' | 'x' | 'y'>)[] } {
  const sizes = columns.map((c) => c.nodes.map((node) => heightOf(node, c.kind)))
  const heights = sizes.map(
    (s) => s.reduce((sum, h) => sum + h, 0) + Math.max(0, s.length - 1) * ROW_GAP,
  )
  const tallest = Math.max(0, ...heights)
  const outColumns: TopologyColumn[] = []
  const outNodes: (N & Pick<TopologyNode, 'column' | 'x' | 'y'>)[] = []
  let x = 0
  columns.forEach((column, index) => {
    const width = NODE_WIDTH[column.kind]
    const top = TITLE_SPACE + (tallest - (heights[index] ?? 0)) / 2
    outColumns.push({
      kind: column.kind,
      count: column.nodes.length,
      x,
      y: top - TITLE_SPACE,
      width,
    })
    let y = top
    column.nodes.forEach((node, row) => {
      outNodes.push({ ...node, column: index, x, y })
      y += (sizes[index]?.[row] ?? 0) + ROW_GAP
    })
    x += width + COLUMN_GAP
  })
  return { columns: outColumns, nodes: outNodes }
}

const estimated = (_node: unknown, kind: TopologyKind) => NODE_HEIGHT[kind]

function place(columns: readonly Placed[]): { columns: TopologyColumn[]; nodes: TopologyNode[] } {
  return stack(columns, estimated)
}

/**
 * The same graph stacked again with the cards' drawn heights (`heights` by node id; a card
 * not measured keeps its estimate), so tall cards never overlap the next one (F-2).
 */
export function restack(
  graph: TopologyGraph,
  heights: ReadonlyMap<string, number>,
): TopologyGraph {
  const columns = graph.columns.map((column, index) => ({
    kind: column.kind,
    nodes: graph.nodes.filter((node) => node.column === index),
  }))
  const placed = stack(columns, (node, kind) => {
    const measured = heights.get(node.id)
    return measured !== undefined && measured > 0 ? measured : NODE_HEIGHT[kind]
  })
  return { columns: placed.columns, nodes: placed.nodes, edges: graph.edges }
}

/** What every view is drawn from: bindings plus the certificates and targets they point at. */
export interface RelationData {
  bindings: readonly TopologyBinding[]
  /** Bound certificates the caller can read; others show their name only. */
  certificates: readonly Certificate[]
  targets: readonly Target[]
  sites: readonly TopologySite[]
}

/** Ids in the order they first appear, so lines cross as little as possible. */
function firstSeen(ids: Iterable<string>): string[] {
  return [...new Set(ids)]
}

function groupBy<T>(items: readonly T[], key: (item: T) => string): Map<string, T[]> {
  const groups = new Map<string, T[]>()
  for (const item of items) {
    const list = groups.get(key(item)) ?? []
    list.push(item)
    groups.set(key(item), list)
  }
  return groups
}

/**
 * Three columns from bindings. From certificates: certificates (in binding order) → their
 * services (grouped per certificate, binding order inside) → targets (first appearance). From
 * devices: targets (by name) → their services (by service, the virtual servers last) →
 * certificates (first appearance).
 *
 * A service is a binding; for FortiADC it is a virtual server with all its certificates (M5
 * WP-4q): a binding that several of them share is on the card of each.
 */
export function relationGraph(data: RelationData, view: TopologyView): TopologyGraph {
  const sites = new Map(data.sites.map((s) => [s.id, s.name]))
  const readable = new Map(data.certificates.map((c) => [c.id, c]))
  const targets = new Map(data.targets.map((t) => [t.id, t]))
  // A binding whose target is not in the data cannot be drawn (the API never sends one).
  const bindings = data.bindings.filter((b) => targets.has(b.target_id))
  const byCertificate = groupBy(bindings, (b) => b.certificate_id)
  const byTarget = groupBy(bindings, (b) => b.target_id)

  const certificateNode = (id: string): Placed['nodes'][number] => {
    const certificate = readable.get(id) ?? null
    return {
      id: nodeId.certificate(id),
      kind: 'certificate',
      level: certificateLevel(certificate),
      linkId: certificate ? id : null,
      certificate,
      certificateName: byCertificate.get(id)?.[0]?.certificate_name ?? '',
    }
  }
  const serviceRow = (row: BindingRow<TopologyBinding>): ServiceRow => {
    const certificate = readable.get(row.binding.certificate_id) ?? null
    return {
      ...row,
      level: serviceLevel(row.binding, row.check),
      pushLevel: pushLevel(row.binding, row.check),
      versionState: certificate
        ? bindingState(row.binding, certificate.current_version?.id ?? null)
        : null,
    }
  }
  const serviceNode = ([key, rows]: [string, ServiceRow[]]): Placed['nodes'][number] => ({
    id: nodeId.service(key),
    kind: 'service',
    level: worstLevel(rows.map((r) => r.level)),
    // With several certificates, each links to its own push.
    linkId: rows.length === 1 ? (rows[0]?.binding.last_job?.id ?? null) : null,
    rows,
  })
  const targetNode = (id: string): Placed['nodes'][number] => {
    const target = targets.get(id) as Target
    return {
      id: nodeId.target(id),
      kind: 'target',
      level: targetLevel(target, byTarget.get(id) ?? []),
      linkId: id,
      target,
      siteName: sites.get(target.site_id) ?? '',
    }
  }

  const cardsOf = (rows: BindingRow<TopologyBinding>[]) => [
    ...groupBy(rows.map(serviceRow), cardKey),
  ]
  let cards: [string, ServiceRow[]][]
  let placed: Placed[]
  if (view === 'certificate') {
    const certOrder = firstSeen(bindings.map((b) => b.certificate_id))
    const ordered = certOrder.flatMap((id) => byCertificate.get(id) ?? [])
    cards = cardsOf(ordered.flatMap((b) => bindingRows([b])))
    placed = [
      { kind: 'certificate', nodes: certOrder.map(certificateNode) },
      { kind: 'service', nodes: cards.map(serviceNode) },
      { kind: 'target', nodes: firstSeen(ordered.map((b) => b.target_id)).map(targetNode) },
    ]
  } else {
    const targetOrder = [...byTarget.keys()].sort((a, b) =>
      (targets.get(a)?.name ?? '').localeCompare(targets.get(b)?.name ?? ''),
    )
    const rows = bindingRows(
      targetOrder.flatMap((id) =>
        [...(byTarget.get(id) ?? [])].sort((a, b) => a.service.localeCompare(b.service)),
      ),
    )
    cards = cardsOf(rows)
    placed = [
      { kind: 'target', nodes: targetOrder.map(targetNode) },
      { kind: 'service', nodes: cards.map(serviceNode) },
      {
        kind: 'certificate',
        nodes: firstSeen(rows.map((r) => r.binding.certificate_id)).map(certificateNode),
      },
    ]
  }

  const { columns, nodes } = place(placed)
  const edges = cards.flatMap(([key, rows]) => cardEdges(key, rows, view))
  return { columns, nodes, edges }
}

/** The card of a row: its virtual server's, or its binding's own. */
function cardKey({ binding, server }: ServiceRow): string {
  return server ? `${binding.target_id}:${encodeURIComponent(server.id)}` : binding.id
}

/** A card's lines, left to right: one for each certificate at that certificate's level, one for
 * the device at the worst of them. */
function cardEdges(key: string, rows: readonly ServiceRow[], view: TopologyView): TopologyEdge[] {
  const service = nodeId.service(key)
  const line = (left: string, right: string, level: StatusLevel): TopologyEdge =>
    view === 'certificate'
      ? { id: `e:${left}:${right}`, source: left, target: right, level }
      : { id: `e:${right}:${left}`, source: right, target: left, level }
  const certificates = [...groupBy(rows, (r) => r.binding.certificate_id)].map(([id, bound]) =>
    line(nodeId.certificate(id), service, worstLevel(bound.map((r) => r.level))),
  )
  const devices = firstSeen(rows.map((r) => r.binding.target_id)).map((id) =>
    line(service, nodeId.target(id), worstLevel(rows.map((r) => r.level))),
  )
  return view === 'certificate' ? [...certificates, ...devices] : [...devices, ...certificates]
}

/** From a certificate: certificate → services (by target name, service) → targets. */
export function certificateGraph(data: CertificateTopology): TopologyGraph {
  return relationGraph({ ...data, certificates: [data.certificate] }, 'certificate')
}

/** From a device: target → services (by service) → certificates. */
export function targetGraph(data: TargetTopology): TopologyGraph {
  return relationGraph({ ...data, targets: [data.target] }, 'target')
}

/** Everything the caller can read, from either side (capped by the API). */
export function overviewGraph(data: OverviewTopology, view: TopologyView): TopologyGraph {
  return relationGraph(data, view)
}

/** The URL query that opens a view: `?certificate=<id>` or `?target=<id>`; `?view=target`
 * is the device view of the overview. */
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

/**
 * Drawn card heights by node id (F-2). Vue Flow (`@xyflow/vue` 2) keeps the size it measured on
 * the internal node (`getInternalNode(id).measured`), not on the node objects its events hand
 * out, so the caller passes the internal nodes. Cards not yet measured are left out.
 */
export function measuredHeights(
  nodes: readonly { id: string; type?: string; measured?: { width?: number; height?: number } }[],
): Map<string, number> {
  const out = new Map<string, number>()
  for (const node of nodes) {
    const height = node.measured?.height ?? 0
    if (node.type === 'card' && height > 0) out.set(node.id, Math.ceil(height))
  }
  return out
}

/** Whether any measured height differs from the one the layout used. */
export function heightsChanged(
  used: ReadonlyMap<string, number>,
  measured: ReadonlyMap<string, number>,
): boolean {
  return [...measured].some(([id, height]) => used.get(id) !== height)
}

/** Whether the canvas shows its minimap: a small graph fits on screen and does not need it. */
export function showMinimap(graph: TopologyGraph): boolean {
  return graph.nodes.length > MINIMAP_MIN_CARDS
}

/**
 * Wheel handling of the canvas (owner request 2026-12-14): a plain wheel never zooms and is left
 * to the page, so scrolling past the canvas keeps scrolling the page. Zoom is Ctrl + wheel or a
 * trackpad pinch (macOS sends a pinch as a wheel with ctrlKey); Vue Flow handles both through its
 * pinch path, which also stops the browser zooming the whole page. No Cmd / Meta + wheel on macOS.
 */
export const WHEEL_ZOOM = {
  zoomOnScroll: false,
  zoomOnPinch: true,
  preventScrolling: false,
  zoomActivationKeyCode: null,
} as const

/** Edge stroke class: failed and rolled back paths in their status color. */
export function edgeClass(level: StatusLevel): string {
  if (level === 'critical') return 'crx-canvas__edge crx-canvas__edge--failed'
  if (level === 'expired') return 'crx-canvas__edge crx-canvas__edge--rolled-back'
  return 'crx-canvas__edge'
}
