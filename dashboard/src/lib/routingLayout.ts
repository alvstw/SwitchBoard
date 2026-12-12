import type { RoutingMapSnapshotDto } from '../api.ts'

export interface FlowNode {
  id: string
  column: 'rule' | 'group' | 'destination'
  label: string
  x: number
  y: number
  width: number
  height: number
  tone: number
}
export interface FlowRibbon {
  from: string
  to: string
  d: string
  tone: number
}
export interface RoutingLayout {
  width: number
  height: number
  columnHeights: { rules: number; groups: number; destinations: number }
  nodes: FlowNode[]
  ribbons: FlowRibbon[]
  counts: {
    rules: number; shown: number; groups: number; exits: number; direct: number; reject: number
    byDestination: Record<string, number>
  }
}

export const ruleId = (index: number) => 'rule-' + String(index)
const row = 64
const centre = (node: FlowNode) => node.y + node.height / 2

// Coordinates are in viewBox units. Bands are connections, never measurements of traffic.
export function ribbonPath(x: number, y: number, endX: number, endY: number): string {
  const bend = (endX - x) * 0.5
  return ['M', x, y, 'C', x + bend, y, endX - bend, endY, endX, endY].join(' ')
}

function connect(from: FlowNode, to: FlowNode, endY: number, groupCount: number) {
  const x = from.x + from.width
  const y = centre(from)
  if (from.column === 'group' && to.column === 'group') {
    // Nested selections turn back to the group column.
    return ['M', x, y, 'C', x + 88, y, x + 88, endY, x, endY].join(' ')
  }
  if (from.column === 'rule' && to.column === 'destination' && groupCount) {
    // Direct targets cross the middle column between rows.
    const lane = Math.max(1, Math.round((y + endY) / (2 * row))) * row
    return [ribbonPath(x, y, 390, lane), 'H 640 C 698', lane, 698, endY, to.x, endY].join(' ')
  }
  return ribbonPath(x, y, to.x, endY)
}

export function routingLayout(snapshot: RoutingMapSnapshotDto): RoutingLayout {
  const { rules, groups, destinations } = snapshot
  const columnHeights = { rules: rules.length * row, groups: groups.length * row, destinations: destinations.length * row }
  const height = Math.max(row, ...Object.values(columnHeights))
  const nodes: FlowNode[] = []
  const links = new Map<string, string>()
  const add = (column: FlowNode['column'], id: string, label: string, i: number, x: number, width: number) =>
    nodes.push({ id, column, label, x, y: i * row + 9, width, height: 46, tone: i % 6 })
  rules.forEach((rule, i) => {
    const id = ruleId(rule.ruleIndex)
    add('rule', id, rule.matchValue ?? rule.matcherSummary, i, 8, 272)
    links.set(id, rule.targetRef)
  })
  groups.forEach((group, i) => {
    add('group', group.id, group.label, i, 408, 208)
    if (group.selectedRef && group.selectedRef !== group.id) links.set(group.id, group.selectedRef)
  })
  destinations.forEach((destination, i) => add('destination', destination.id, destination.label, i, 756, 236))

  const byId = new Map(nodes.map(node => [node.id, node]))
  const incoming = new Map<FlowNode, FlowNode[]>()
  for (const [source, target] of links) {
    const from = byId.get(source)
    const to = byId.get(target)
    if (!from || !to || to.column === 'rule') continue
    const arrivals = incoming.get(to) ?? []
    arrivals.push(from)
    incoming.set(to, arrivals)
  }
  const ribbons: FlowRibbon[] = []
  for (const [to, arrivals] of incoming) {
    arrivals.sort((a, b) => a.y - b.y)
    arrivals.forEach((from, i) => {
      const port = centre(to) + ((i + 0.5) / arrivals.length - 0.5) * 36
      if (from.column === 'rule') from.tone = to.tone
      ribbons.push({ from: from.id, to: to.id, d: connect(from, to, port, groups.length), tone: from.tone })
    })
  }
  const byDestination = { ...snapshot.destinationCounts }
  return {
    width: 1000, height, nodes, ribbons, columnHeights,
    counts: {
      rules: snapshot.totalRuleCount, shown: rules.length, groups: groups.length,
      exits: destinations.filter(d => d.kind === 'Exit').length,
      direct: byDestination['DIRECT'] ?? 0, reject: byDestination['REJECT'] ?? 0, byDestination,
    },
  }
}

// Walk each direction separately. A shared exit does not pull siblings into a selected rule's path.
export function connectedPath(layout: RoutingLayout, id: string): Set<string> {
  const active = new Set<string>()
  if (!layout.nodes.some(node => node.id === id)) return active
  for (const reverse of [false, true]) {
    const edges = new Map<string, string[]>()
    for (const ribbon of layout.ribbons) {
      const [a, b] = reverse ? [ribbon.to, ribbon.from] as const : [ribbon.from, ribbon.to] as const
      const links = edges.get(a) ?? []
      links.push(b)
      edges.set(a, links)
    }
    const seen = new Set([id])
    for (const key of seen) {
      active.add(key)
      for (const next of edges.get(key) ?? []) seen.add(next)
    }
  }
  return active
}
