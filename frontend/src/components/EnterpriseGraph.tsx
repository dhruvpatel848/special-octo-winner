import cytoscape, { type Core, type ElementDefinition, type NodeSingular } from 'cytoscape'
import { Layers, Maximize2, Minus, Plus, Search, X, Zap } from 'lucide-react'
import * as React from 'react'
import { Badge } from '@/components/ui/badge'
import { Spinner } from '@/components/ui/misc'
import { useApi } from '@/lib/api'
import { cn, titleCase } from '@/lib/utils'

/* --------------------------------------------------------------------------
 * Semantic Palette & Crisp Inline Vector Icons (Zero Runtime Overhead)
 * -------------------------------------------------------------------------- */
export const STATE_COLOR: Record<string, string> = {
  healthy: '#1a2138',
  recovered: '#10b981',
  discovered: '#8d5cfc',
  suspicious: '#f59e0b',
  compromised: '#f43f5e',
  isolated: '#fb923c',
  recovering: '#fe4a23',
  degraded: '#f59e0b',
  patched: '#fe4a23',
}

const STATE_LABEL: Record<string, string> = {
  healthy: 'Healthy',
  discovered: 'Newly seen',
  suspicious: 'Suspicious / Shadow',
  compromised: 'Compromised',
  isolated: 'Contained',
  recovering: 'Recovering',
  recovered: 'Recovered',
  degraded: 'Stopped / Degraded',
}

function svgUri(path: string, stroke = '#eef2fb'): string {
  const s = `<svg xmlns="http://www.w3.org/2000/svg" width="24" height="24" viewBox="0 0 24 24" fill="none" stroke="${stroke}" stroke-width="1.9" stroke-linecap="round" stroke-linejoin="round">${path}</svg>`
  return `data:image/svg+xml;utf8,${encodeURIComponent(s)}`
}

const ICONS = {
  globe: svgUri('<circle cx="12" cy="12" r="9"/><path d="M3.6 9h16.8M3.6 15h16.8"/><path d="M12 3a14.5 14.5 0 0 0 0 18 14.5 14.5 0 0 0 0-18"/>', '#fb7185'),
  vpc: svgUri('<rect x="3" y="4" width="18" height="6" rx="1.5"/><rect x="3" y="14" width="18" height="6" rx="1.5"/><path d="M7 7h.01M7 17h.01"/>', '#60a5fa'),
  subnet: svgUri('<circle cx="6" cy="6" r="2.5"/><circle cx="18" cy="6" r="2.5"/><circle cx="12" cy="18" r="2.5"/><path d="M8 7.5l3 8M16 7.5l-3 8"/>', '#93c5fd'),
  vm: svgUri('<path d="M17.5 19H9a7 7 0 1 1 6.71-9h1.79a4.5 4.5 0 1 1 0 9Z"/>', '#c4b5fd'),
  vmAlert: svgUri('<path d="M17.5 19H9a7 7 0 1 1 6.71-9h1.79a4.5 4.5 0 1 1 0 9Z"/><path d="M12 10v3m0 3h.01"/>', '#fecdd3'),
  fleet: svgUri('<polygon points="12 2 2 7 12 12 22 7 12 2"/><polyline points="2 12 12 17 22 12"/><polyline points="2 17 12 22 22 17"/>', '#fcd34d'),
  server: svgUri('<rect x="3" y="3" width="18" height="7" rx="2"/><rect x="3" y="14" width="18" height="7" rx="2"/><circle cx="7" cy="6.5" r="1"/><circle cx="7" cy="17.5" r="1"/>', '#a7f3d0'),
  service: svgUri('<path d="M12 2v4m0 12v4M4.93 4.93l2.83 2.83m8.48 8.48 2.83 2.83M2 12h4m12 0h4"/><circle cx="12" cy="12" r="4"/>', '#cbd5e1'),
  process: svgUri('<path d="m21.73 18-8-14a2 2 0 0 0-3.48 0l-8 14A2 2 0 0 0 4 21h16a2 2 0 0 0 1.73-3Z"/><path d="M12 9v4m0 4h.01"/>', '#fecaca'),
  crown: svgUri('<path d="M12 22s8-4 8-10V5l-8-3-8 3v7c0 6 8 10 8 10z"/><path d="m9 12 2 2 4-4"/>', '#6ee7b7'),
}

export const KIND: Record<string, { shape: string; size: number; label: string; border: string; icon: string }> = {
  server: { shape: 'round-rectangle', size: 56, label: 'Defended Host', border: '#8d5cfc', icon: ICONS.server },
  workload: { shape: 'round-hexagon', size: 50, label: 'Protected Crown Jewel', border: '#10b981', icon: ICONS.crown },
  cloud: { shape: 'round-rectangle', size: 42, label: 'GCP Compute CI', border: '#818cf8', icon: ICONS.vm },
  fleet: { shape: 'round-rectangle', size: 46, label: 'Grouped VM Fleet', border: '#f59e0b', icon: ICONS.fleet },
  service: { shape: 'round-rectangle', size: 36, label: 'Exposed Service', border: '#64748b', icon: ICONS.service },
  process: { shape: 'round-triangle', size: 42, label: 'Untrusted Process', border: '#f43f5e', icon: ICONS.process },
  network: { shape: 'round-diamond', size: 38, label: 'VPC / Subnet / Gateway', border: '#fe4a23', icon: ICONS.subnet },
  remote: { shape: 'ellipse', size: 36, label: 'External / Internet', border: '#fb7185', icon: ICONS.globe },
}

const LANES = [
  { id: 'lane-ext', label: '01 · EXTERNAL & INTERNET', x: -640 },
  { id: 'lane-net', label: '02 · CLOUD & LAN NETWORK', x: -320 },
  { id: 'lane-cloud', label: '03 · GCP COMPUTE WORKLOADS', x: 10 },
  { id: 'lane-host', label: '04 · DEFENDED WORKSPACE HOST', x: 350 },
  { id: 'lane-crown', label: '05 · CROWN JEWEL SERVICES', x: 670 },
]

type ClusterGroup = {
  id: string
  hostname: string
  category: string
  asset_type: string
  status: string
  criticality: string
  zone: string
  ip?: string
  members: any[]
  isCluster: true
  software: Record<string, any>
  tags: string[]
}

function shortLabel(n: any): string {
  if (n.isCluster) return `${n.hostname}\n${n.members.length} · ${titleCase(n.status)}`
  const name = String(n.hostname || n.id)
    .replace(/^gcp-vm-.*?-/, '')
    .replace(/\s*\(asia-south1\)/, '')
  if(n.cloud_alerts)return name+"\n"+n.cloud_alerts+" cloud alerts"
  const risk = n.software?.risk_score
  if ((n.tags ?? []).includes('internet-exposed')) return `${name}\nEXPOSED${risk==null?'':' · Risk '+risk}`
  if (n.category === 'server' && n.ip) return `${name}\n${n.ip}`
  return name.length > 32 ? name.slice(0, 30) + '…' : name
}

function assignLane(n: any): string {
  const id = String(n.id || '')
  if (id === 'gcp-internet' || n.category === 'remote' || n.zone === 'internet') return 'lane-ext'
  if (id.startsWith('gcp-net-') || id.startsWith('gcp-sub-') || (n.category === 'network' && n.zone === 'gcp')) return 'lane-net'
  if (n.category === 'cloud' || id.startsWith('gcp-vm-') || n.zone === 'gcp') return 'lane-cloud'
  if (n.category === 'workload' || n.category === 'ot' || n.category === 'identity' || (n.services?.length && n.category !== 'server' && n.category !== 'service')) {
    return 'lane-crown'
  }
  if (n.category === 'network' && n.zone === 'lan') return 'lane-net'
  return 'lane-host'
}

type PathData = {hops:{from:string;to:string}[]}[]
const linkKey=(a:string,b:string)=>JSON.stringify([a,b])

// Keep flagged assets and predicted route endpoints distinct at every graph size.
function buildSmartGraph(rawNodes:any[],rawEdges:any[],smartMode:boolean,anchors:Set<string>) {
  const clusters=new Map<string,ClusterGroup>()
  if(!smartMode)return {nodes:rawNodes,edges:rawEdges,clusters}
  const memberToCluster=new Map<string,string>()
  const keptNodes:any[]=[]
  const buckets=new Map<string,any[]>()
  const titles:Record<string,string>={service:'Services',process:'Processes',remote:'Remote endpoints',cloud:'Cloud resources',network:'Network devices'}
  for(const node of rawNodes){
    if(!Object.hasOwn(titles,node.category) || anchors.has(node.id) ||
       node.tags?.includes('internet-exposed') || ['compromised','suspicious','isolated','recovering'].includes(node.status) ||
       node.criticality==='critical' || node.id.startsWith('net-gw-') || node.id.startsWith('gcp-net-')){
      keptNodes.push(node)
      continue
    }
    const key=JSON.stringify([assignLane(node),node.category,node.zone,node.status])
    if(!buckets.has(key))buckets.set(key,[])
    buckets.get(key)!.push(node)
  }
  for(const [key,members] of buckets){
    if(members.length<3){keptNodes.push(...members);continue}
    const {category,zone,status}=members[0]
    const id='cluster-'+encodeURIComponent(key)
    for(const n of members)memberToCluster.set(n.id,id)
    const risks=members.map(m=>m.software?.risk_score).filter(Number.isFinite)
    const criticality=['critical','high','medium','low'].find(c=>members.some(m=>m.criticality===c))??'unknown'
    const cluster:ClusterGroup={id,category,zone,status,criticality,members,isCluster:true,
      hostname:titles[category],asset_type:titles[category],tags:['cluster'],
      software:{risk_score:risks.length?Math.max(...risks):undefined,member_count:members.length}}
    clusters.set(id,cluster)
    keptNodes.push(cluster)
  }

  // Remap & deduplicate edges across clusters
  const edgeMap = new Map<string, any>()
  for (const e of rawEdges) {
    const u = memberToCluster.get(e.source) ?? e.source
    const v = memberToCluster.get(e.target) ?? e.target
    if (u === v) continue
    const key = `${u}->${v}:${e.relation}`
    if (!edgeMap.has(key)) {
      edgeMap.set(key, { ...e, id: key, source: u, target: v, count: 1 })
    } else {
      edgeMap.get(key).count += 1
    }
  }

  return { nodes: keptNodes, edges: Array.from(edgeMap.values()), clusters }
}

function computeLanePositions(nodes: any[], compact?: boolean): { positions: Record<string, { x: number; y: number }>; activeLanes: typeof LANES } {
  const byLane: Record<string, any[]> = {}
  for (const n of nodes) {
    const l = assignLane(n)
    ;(byLane[l] ??= []).push(n)
  }

  const critRank: Record<string, number> = { critical: 0, high: 1, medium: 2, low: 3 }
  const positions: Record<string, { x: number; y: number }> = {}
  const activeLanes = LANES.filter((l) => (byLane[l.id]?.length ?? 0) > 0)
  const dx = compact ? 275 : 310
  const startX = -((activeLanes.length - 1) * dx) / 2

  let extra = 0
  activeLanes.forEach((lane, laneIdx) => {
    const items = byLane[lane.id] ?? []
    items.sort((a, b) => {
      const aExp = (a.tags ?? []).includes('internet-exposed') || a.category === 'server' || a.category === 'workload' ? -1 : 0
      const bExp = (b.tags ?? []).includes('internet-exposed') || b.category === 'server' || b.category === 'workload' ? -1 : 0
      if (aExp !== bExp) return aExp - bExp
      const ca = critRank[a.criticality] ?? 2
      const cb = critRank[b.criticality] ?? 2
      return ca !== cb ? ca - cb : String(a.hostname || a.id).localeCompare(String(b.hostname || b.id))
    })

    const baseX = startX + laneIdx * dx + extra
    const maxPerCol = Math.max(3, Math.ceil(Math.sqrt(items.length)))
    const cols = Math.ceil(items.length / maxPerCol)
    const colGap = 182
    extra += (cols - 1) * colGap
    const rowGap = compact ? 100 : 116

    items.forEach((n, idx) => {
      const col = Math.floor(idx / maxPerCol)
      const row = idx % maxPerCol
      const rowsInThisCol = Math.min(maxPerCol, items.length - col * maxPerCol)
      const x = baseX + (col - (cols - 1) / 2) * colGap
      const y = (row - (rowsInThisCol - 1) / 2) * rowGap
      positions[n.id] = { x, y }
    })
  })

  return { positions, activeLanes }
}

function buildCytoscapeElements(
  rawData: any,
  selectedService: string | null | undefined,
  smartMode: boolean,
  paths: PathData,
  compact?: boolean,
) {
  const hops=paths.flatMap(p=>p.hops)
  const anchors=new Set(hops.flatMap(h=>[h.from,h.to]))
  const pathLinks=new Set(hops.map(h=>linkKey(h.from,h.to)))
  const { nodes, edges, clusters } = buildSmartGraph(rawData.nodes ?? [], rawData.edges ?? [], smartMode,anchors)
  const { positions, activeLanes } = computeLanePositions(nodes, compact)
  const svc = selectedService ? (rawData.services ?? []).find((s: any) => s.id === selectedService) : null
  const inSvc = new Set<string>(svc?.assets ?? [])

  const els: ElementDefinition[] = []

  // Compound swimlane zone cards
  if (!compact) {
    for (const lane of activeLanes) {
      els.push({
        data: { id: lane.id, label: lane.label },
        classes: 'swimlane',
        selectable: false,
        grabbable: false,
      })
    }
  }

  for(const group of clusters.values()){
    if(group.members.some(m=>inSvc.has(m.id)))inSvc.add(group.id)
  }

  for (const n of nodes) {
    const isExposed = (n.tags ?? []).includes('internet-exposed')
    const kindKey = n.isCluster && n.category === 'fleet' ? 'fleet' : (n.category in KIND ? n.category : 'service')
    const k = KIND[kindKey]
    const st = n.status in STATE_COLOR ? n.status : 'healthy'
    const fill = isExposed && st === 'healthy' ? '#3b1322' : STATE_COLOR[st]
    const border = isExposed ? '#f43f5e' : st === 'healthy' ? k.border : STATE_COLOR[st]
    const icon = isExposed && kindKey === 'cloud' ? ICONS.vmAlert : n.id?.startsWith('gcp-net-') ? ICONS.vpc : k.icon
    const laneId = assignLane(n)

    const memberSvcHit = n.isCluster && n.members.some((m: any) => inSvc.has(m.id))
    const faded = svc && !inSvc.has(n.id) && !memberSvcHit

    els.push({
      data: {
        id: n.id,
        parent: !compact ? laneId : undefined,
        label: shortLabel(n),
        kind: n.category === 'fleet' ? 'cloud' : n.category,
        status: st,
        color: fill,
        border,
        icon,
        shape: k.shape,
        size: compact ? Math.round(k.size * 0.86) : k.size,
        raw: n,
      },
      position: positions[n.id] ?? { x: 0, y: 0 },
      classes: [
        n.category,
        isExposed || st === 'compromised' ? 'alert-crit' : st === 'suspicious' ? 'alert-warn' : '',
        faded ? 'faded' : '',
      ].filter(Boolean).join(' '),
    })
  }

  const useFastStraight = edges.length > 75

  for (const e of edges) {
    const isAttackEdge = pathLinks.has(linkKey(e.source,e.target)) || pathLinks.has(linkKey(e.target,e.source))
    const faded = svc && !(inSvc.has(e.source) || inSvc.has(e.target))
    els.push({
      data: {
        id: e.id,
        source: e.source,
        target: e.target,
        relation: e.relation,
        meta: e.meta ?? {},
        w: isAttackEdge ? 2.4 : 1.25,
      },
      classes: [
        useFastStraight ? 'straight' : 'smooth',
        isAttackEdge ? 'attack-edge' : '',
        e.relation === 'connects_to' ? 'flow' : '',
        faded ? 'faded' : '',
      ].filter(Boolean).join(' '),
    })
  }

  return { els, clusters, visibleNodes: nodes.length, visibleEdges: edges.length }
}

const FONT = 'Albert Sans Variable, Segoe UI, system-ui, sans-serif'
const STYLE: any[] = [
  {
    selector: 'node.swimlane',
    style: {
      'background-color': '#1d1d1d',
      'background-opacity': 0.72,
      'border-color': '#393939',
      'border-width': 1,
      shape: 'round-rectangle',
      padding: '28px',
      label: 'data(label)',
      color: '#bcb6bb',
      'font-size': 14,
      'font-weight': 700,
      'font-family': FONT,
      'text-valign': 'top',
      'text-halign': 'center',
      'text-margin-y': -10,
      events: 'no',
    },
  },
  {
    selector: 'node[size]',
    style: {
      'background-color': 'data(color)',
      'background-image': 'data(icon)',
      'background-width': '54%',
      'background-height': '54%',
      'background-position-x': '50%',
      'background-position-y': '50%',
      'border-color': 'data(border)',
      'border-width': 2,
      shape: 'data(shape)',
      width: 'data(size)',
      height: 'data(size)',
      label: 'data(label)',
      color: '#e2e8f0',
      'font-size': 15,
      'font-weight': 500,
      'font-family': FONT,
      'text-valign': 'bottom',
      'text-margin-y': 6,
      'text-wrap': 'wrap',
      'text-max-width': '138px',
      'line-height': 1.25,
      'text-outline-color': '#0a0c14',
      'text-outline-width': 3,
      'min-zoomed-font-size': 0,
    },
  },
  {
    selector: 'node.server',
    style: {
      'font-size': 16,
      'font-weight': 700,
      color: '#ffffff',
      'border-width': 3,
      'underlay-color': '#8d5cfc',
      'underlay-padding': 8,
      'underlay-opacity': 0.22,
      'underlay-shape': 'round-rectangle',
    },
  },
  {
    selector: 'node.workload',
    style: {
      'font-size': 15,
      'font-weight': 700,
      color: '#a7f3d0',
      'border-width': 2.5,
      'underlay-color': '#10b981',
      'underlay-padding': 7,
      'underlay-opacity': 0.18,
    },
  },
  {
    selector: 'node.alert-crit',
    style: {
      'underlay-color': '#f43f5e',
      'underlay-padding': 10,
      'underlay-opacity': 0.32,
      'underlay-shape': 'ellipse',
      color: '#fecdd3',
      'font-weight': 700,
    },
  },
  {
    selector: 'node.alert-warn',
    style: {
      'underlay-color': '#f59e0b',
      'underlay-padding': 7,
      'underlay-opacity': 0.18,
      color: '#fde68a',
    },
  },
  {
    selector: 'node:selected',
    style: {
      'overlay-color': '#8d5cfc',
      'overlay-opacity': 0.24,
      'overlay-padding': 8,
    },
  },
  {
    selector: 'edge',
    style: {
      width: 'data(w)',
      'line-color': '#575354',
      'target-arrow-shape': 'triangle',
      'target-arrow-color': '#3b4975',
      'arrow-scale': 0.75,
      opacity: 0.58,
    },
  },
  { selector: 'edge.smooth', style: { 'curve-style': 'bezier' } },
  { selector: 'edge.straight', style: { 'curve-style': 'straight' } },
  {
    selector: 'edge.flow',
    style: {
      'line-style': 'dashed',
      'line-dash-pattern': [3, 6],
      'line-color': '#ab8cff',
      'target-arrow-color': '#ab8cff',
      opacity: 0.5,
    },
  },
  {
    selector: 'edge.attack-edge',
    style: {
      'line-color': '#f43f5e',
      'target-arrow-color': '#f43f5e',
      width: 2.5,
      opacity: 0.95,
      'line-style': 'dashed',
      'line-dash-pattern': [7, 4],
      'z-index': 20,
    },
  },
  { selector: '.faded', style: { opacity: 0.12 } },
  { selector: '.dim', style: { opacity: 0.14 } },
  {
    selector: 'edge.hl',
    style: {
      'line-color': '#a78bfa',
      'target-arrow-color': '#a78bfa',
      opacity: 1,
      width: 2.6,
      label: 'data(relLabel)',
      'font-size': 10,
      color: '#eef2fb',
      'text-background-color': '#0f121d',
      'text-background-opacity': 0.92,
      'text-background-padding': '3px',
      'font-family': FONT,
      'z-index': 30,
    },
  },
  {
    selector: 'edge.attack-edge.hl',
    style: {
      'line-color': '#fb7185',
      'target-arrow-color': '#fb7185',
    },
  },
  { selector: 'node.hidden, edge.hidden', style: { display: 'none' } },
]

function relLabel(e: any) {
  const m = e.meta ?? {}
  if (e.relation === 'connects_to') return `${(m.processes ?? []).slice(0, 2).join(', ')} → :${(m.ports ?? []).slice(0, 3).join(',')}`
  if (e.relation === 'runs_on' && m.port) return `port ${m.port} · ${m.process ?? ''}`
  if (e.relation === 'exposes') return '0.0.0.0/0 Firewall Exposure'
  if (e.relation === 'hosts_runtime' || e.relation === 'hosted_on_cloud_vm') return 'Cloud ↔ Host Runtime Bridge'
  return titleCase(e.relation)
}

const FILTERS = [
  { id: 'cloud', label: 'GCP Cloud' },
  { id: 'service', label: 'Services' },
  { id: 'network', label: 'Network' },
  { id: 'remote', label: 'Internet' },
  { id: 'process', label: 'Processes' },
]

export function EnterpriseGraph({
  onSelect,
  paths,
  graph,
  selectedService,
  className,
  compact,
}: {
  graph?: {nodes:unknown[];edges:unknown[]}
  paths?: PathData
  onSelect?: (id: string) => void
  selectedService?: string | null
  className?: string
  compact?: boolean
}) {
  // Throttled to 2500ms so background telemetry never causes frame drops
  const { data: fetched, loading } = useApi(graph ? null : '/api/graph', ['graph', 'reset'], 2500)
  const data=graph??fetched
  const ref = React.useRef<HTMLDivElement>(null)
  const cy = React.useRef<Core | null>(null)
  const selectRef = React.useRef(onSelect)
  selectRef.current = onSelect

  const [smartMode, setSmartMode] = React.useState(true)
  const [showAttackPaths, setShowAttackPaths] = React.useState(false)
  const [activeCluster, setActiveCluster] = React.useState<ClusterGroup | null>(null)
  const clustersRef = React.useRef<Map<string, ClusterGroup>>(new Map())
  const sigRef = React.useRef<string>('')

  const [tip, setTip] = React.useState<{ x: number; y: number; n: any; edges: number } | null>(null)
  const [hidden, setHidden] = React.useState<Set<string>>(new Set())
  const [q, setQ] = React.useState('')
  const [counts, setCounts] = React.useState<{ visible: number; total: number }>({ visible: 0, total: 0 })

  // Initialize lightweight, zero-idle-CPU Cytoscape canvas
  React.useEffect(() => {
    if (!ref.current) return
    const c = cytoscape({
      container: ref.current,
      style: STYLE,
      layout: { name: 'preset' },
      minZoom: 0.3,
      maxZoom: 2.5,
      wheelSensitivity: 0.22,
      boxSelectionEnabled: false,
      textureOnViewport: false,
      motionBlur: false,
    })
    cy.current = c
    if(import.meta.env.DEV) Object.assign(window,{__cy:c})
    sigRef.current = ''

    c.on('tap', 'node', (evt) => {
      const target = evt.target as NodeSingular
      if (target.hasClass('swimlane')) return
      const id = target.id()
      const cluster = clustersRef.current.get(id)
      if (cluster) {
        setActiveCluster(cluster)
      } else {
        setActiveCluster(null)
        selectRef.current?.(id)
      }
    })

    c.on('mouseover', 'node', (evt) => {
      const n = evt.target as NodeSingular
      if (n.hasClass('swimlane')) return
      const hood = n.closedNeighborhood()
      c.batch(() => {
        c.elements().not(hood).not('.swimlane').addClass('dim')
        hood.edges().forEach((e) => {
          e.data('relLabel', relLabel(e.data()))
          e.addClass('hl')
        })
      })
      const p = n.renderedPosition()
      setTip({ x: Math.min(p.x,c.width()-285), y: Math.min(p.y,c.height()-200)+(c.container()?.offsetTop??0), n: n.data('raw'), edges: n.connectedEdges().length })
    })

    c.on('mouseout', 'node', () => {
      c.batch(() => {
        c.elements().removeClass('dim')
        c.edges().removeClass('hl')
      })
      setTip(null)
    })

    c.on('pan zoom', () => setTip(null))

    return () => {
      if(import.meta.env.DEV) Reflect.deleteProperty(window,"__cy")
      c.destroy()
      cy.current = null
    }
  }, [])

  // Fast diff-gated element sync (never re-layouts if structure & statuses are unchanged)
  React.useEffect(() => {
    const c = cy.current
    if (!c || !data) return

    const built = buildCytoscapeElements(data, selectedService, smartMode, showAttackPaths && paths ? paths : [], compact)
    clustersRef.current = built.clusters
    setActiveCluster(old=>old ? built.clusters.get(old.id)??null : null)
    setCounts({ visible: built.visibleNodes, total: data.nodes?.length ?? 0 })

    const sig = JSON.stringify({
      smartMode,
      showAttackPaths,
      selectedService,
      assets: built.els.map(e=>[e.data.label,e.data.meta,e.data.raw?.software?.risk_score]),
      nodes: built.els.filter((e) => !e.data.source).map((e) => `${e.data.id}:${e.data.status}:${e.classes}`),
      edges: built.els.filter((e) => e.data.source).map((e) => `${e.data.id}:${e.classes}`),
    })
    if (sig === sigRef.current) {
      c.batch(()=>{for(const el of built.els)if(el.data.raw && el.data.id)c.getElementById(el.data.id).data('raw',el.data.raw)})
      return
    }
    const modeChanged = !sigRef.current.includes(`"smartMode":${smartMode}`)
    const overlayChanged = !sigRef.current.includes(`"showAttackPaths":${showAttackPaths}`)
    const firstRender = sigRef.current === ''
    sigRef.current = sig

    c.batch(() => {
      c.elements().remove()
      c.add(built.els)
    })

    if (firstRender || modeChanged || overlayChanged) {
      c.fit(undefined, compact ? 24 : 30)
    }
  }, [data, selectedService, smartMode, showAttackPaths, compact, paths])

  // Apply category pill filters
  React.useEffect(() => {
    const c = cy.current
    if (!c) return
    c.batch(() => {
      c.nodes().forEach((n) => {
        if (!n.hasClass('swimlane')) n.toggleClass('hidden', hidden.has(n.data('kind')))
      })
      c.edges().forEach((e) => {
        e.toggleClass('hidden', e.source().hasClass('hidden') || e.target().hasClass('hidden'))
      })
    })
  }, [hidden, data, smartMode, showAttackPaths, paths, selectedService])

  const doSearch = (v: string) => {
    setQ(v)
    const c = cy.current
    if (!c) return
    c.elements().removeClass('dim')
    if (!v.trim()) return
    const term = v.toLowerCase()
    const hits = c.nodes().filter((n) => {
      if (n.hasClass('swimlane')) return false
      const raw = n.data('raw')
      const memberMatch = raw?.isCluster && raw.members?.some((m: any) => `${m.hostname} ${m.ip ?? ''} ${m.id}`.toLowerCase().includes(term))
      return memberMatch || `${n.data('label')} ${raw?.ip ?? ''} ${n.id()}`.toLowerCase().includes(term)
    })
    if (hits.nonempty()) {
      c.elements().not(hits.closedNeighborhood()).not('.swimlane').addClass('dim')
      c.animate({ fit: { eles: hits.closedNeighborhood(), padding: 90 } } as any, { duration: 280 })
    }
  }

  const zoom = (f: number) => {
    const c = cy.current
    if (!c) return
    c.animate({ zoom: { level: c.zoom() * f, renderedPosition: { x: c.width() / 2, y: c.height() / 2 } } } as any, { duration: 180 })
  }

  return (
    <div className={cn('relative flex flex-col overflow-hidden bg-[#111111]', className)}>
      <div ref={ref} className="relative min-h-0 w-full flex-1" data-testid="enterprise-graph" />
      {loading && !data && <div className="absolute inset-0 grid place-items-center"><Spinner /></div>}

      {!compact && (
        <div className="order-first z-10 flex shrink-0 items-center gap-2 overflow-x-auto p-3 pr-16 whitespace-nowrap [&>*]:shrink-0">
          <label className="flex items-center gap-1.5 rounded-lg border border-ink-700 bg-ink-900/95 px-2.5 py-1 text-xs text-ink-300 shadow-md focus-within:border-accent">
            <Search className="size-3.5 text-ink-400" />
            <input
              value={q}
              onChange={(e) => doSearch(e.target.value)}
              placeholder="Search name or IP…"
              aria-label="Search graph"
              className="w-44 bg-transparent text-ink-100 outline-none placeholder:text-ink-500"
            />
          </label>

          {/* Smart Clustered vs All Nodes Toggle */}
          <button
            type="button"
            onClick={() => {
              setActiveCluster(null)
              setSmartMode((v) => !v)
            }}
            className={cn(
              'flex cursor-pointer items-center gap-1.5 rounded-lg border px-2.5 py-1 text-[13px] font-semibold shadow-md transition-colors',
              smartMode
                ? 'border-accent/50 bg-accent/20 text-ink-100'
                : 'border-ink-700 bg-ink-900/95 text-ink-300 hover:text-ink-100',
            )}
          >
            <Layers className="size-3.5 text-accent" />
            {smartMode ? `Grouped (${counts.visible})` : `All Nodes (${counts.total})`}
          </button>

          {/* Highlight Attack Paths Toggle */}
          <button
            type="button"
            aria-pressed={showAttackPaths}
            disabled={!paths?.length}
            onClick={() => setShowAttackPaths((v) => !v)}
            className={cn(
              'flex cursor-pointer items-center gap-1 rounded-lg border px-2.5 py-1 text-[13px] font-semibold shadow-md transition-colors',
              showAttackPaths
                ? 'border-crit/50 bg-crit/15 text-crit'
                : 'border-ink-700 bg-ink-900/95 text-ink-400 hover:text-ink-200',
            )}
          >
            <Zap className="size-3" />
            Highlight paths
          </button>

          <span className="mx-0.5 h-4 w-px bg-ink-750" />

          {FILTERS.map((f) => {
            const off = hidden.has(f.id)
            return (
              <button
                key={f.id}
                type="button"
                aria-pressed={!off}
                onClick={() => setHidden((h) => { const n = new Set(h); off ? n.delete(f.id) : n.add(f.id); return n })}
                className={cn(
                  'cursor-pointer rounded-md border px-2 py-1 text-[13px] transition-colors',
                  off ? 'border-ink-750 bg-ink-900/80 text-ink-500 line-through' : 'border-ink-700 bg-ink-900/90 text-ink-200 hover:border-accent/50',
                )}
              >
                {f.label}
              </button>
            )
          })}
        </div>
      )}

      {/* Zoom & Fit Controls */}
      <div className="absolute right-2 top-2 z-10 flex flex-col gap-1 bg-ink-950 rounded-lg">
        {[
          { i: <Plus className="size-3.5" />, f: () => zoom(1.25), l: 'Zoom in' },
          { i: <Minus className="size-3.5" />, f: () => zoom(0.8), l: 'Zoom out' },
          { i: <Maximize2 className="size-3.5" />, f: () => cy.current?.fit(undefined, compact ? 22 : 42), l: 'Fit graph' },
        ].map((b) => (
          <button
            key={b.l}
            type="button"
            className="cursor-pointer rounded-md border border-ink-700 bg-ink-900/90 p-1.5 text-ink-300 shadow hover:border-accent/50 hover:text-ink-100"
            aria-label={b.l}
            title={b.l}
            onClick={b.f}
          >
            {b.i}
          </button>
        ))}
      </div>

      {/* Interactive Fleet Cluster Inspector */}
      {activeCluster && (
        <div className="absolute bottom-3 left-3 z-20 w-88 max-w-[calc(100%-24px)] rounded-xl border border-accent/40 bg-ink-900/95 p-3.5 shadow-2xl backdrop-blur">
          <div className="flex items-start justify-between gap-2 border-b border-ink-750 pb-2">
            <div>
              <div className="text-xs font-bold text-ink-100">{activeCluster.hostname}</div>
              <div className="text-[13px] text-ink-400">{activeCluster.members.length} grouped assets · click any member to inspect</div>
            </div>
            <button type="button" onClick={() => setActiveCluster(null)} aria-label="Close group" className="cursor-pointer text-ink-400 hover:text-ink-100">
              <X className="size-4" />
            </button>
          </div>
          <div className="mt-2 max-h-56 space-y-1 overflow-y-auto pr-1">
            {activeCluster.members.map((m: any) => (
              <button
                key={m.id}
                type="button"
                onClick={() => selectRef.current?.(m.id)}
                className="flex w-full cursor-pointer items-center justify-between gap-2 rounded-md border border-ink-800 bg-ink-850/80 px-2.5 py-1.5 text-left text-xs hover:border-accent/50"
              >
                <div className="min-w-0">
                  <div className="truncate font-mono text-[14px] text-ink-100">{m.hostname}</div>
                  <div className="text-xs text-ink-400">{m.ip ?? m.asset_type}</div>
                </div>
                <Badge tone={m.status === 'healthy' ? 'ok' : 'warn'}>{m.software?.gcp_status ?? m.status}</Badge>
              </button>
            ))}
          </div>
        </div>
      )}

      {tip && <NodeTip tip={tip} />}
    </div>
  )
}

function NodeTip({ tip }: { tip: { x: number; y: number; n: any; edges: number } }) {
  const n = tip.n
  if (!n) return null
  const sw = n.software ?? {}
  const rows: [string, React.ReactNode][] = [
    ['Type', n.asset_type],
    ['Address', n.ip],
    ['State', STATE_LABEL[n.status] ?? titleCase(n.status ?? '')],
    ['Risk Score', sw.risk_score != null ? `${sw.risk_score} / 100` : undefined],
    ['Tier', sw.classification_tier ? String(sw.classification_tier).replace('_', ' · ') : undefined],
  ]
  if (sw.process) rows.push(['Process', `${sw.process}${sw.pid ? ` (PID ${sw.pid})` : ''}`])
  if (n.os) rows.push(['OS', n.os])
  rows.push(['Links', tip.edges])

  return (
    <div
      className="pointer-events-none absolute z-20 w-64 rounded-xl border border-ink-600 bg-ink-900/95 p-3 text-xs shadow-2xl backdrop-blur"
      style={{
        left: Math.max(12, Math.min(tip.x + 18, 920)),
        top: Math.max(12, tip.y - 20),
        transform: tip.x > 640 ? 'translateX(calc(-100% - 36px))' : undefined,
      }}
    >
      <div className="mb-1.5 flex items-center gap-2">
        <span className="size-2.5 rounded-full" style={{ background: n.status === 'healthy' ? '#10b981' : STATE_COLOR[n.status] ?? '#818cf8' }} />
        <span className="truncate font-semibold text-ink-100">{n.hostname}</span>
      </div>
      <div className="space-y-0.5">
        {rows.filter(([, v]) => v !== undefined && v !== null && v !== '').map(([k, v]) => (
          <div key={k} className="grid grid-cols-[74px_1fr] gap-2">
            <span className="text-ink-400">{k}</span>
            <span className="truncate text-ink-200">{v}</span>
          </div>
        ))}
      </div>
      <div className="mt-2 text-xs text-accent">
        {n.isCluster ? `Click to expand ${n.members.length} grouped assets` : 'Click to open full CI dossier'}
      </div>
    </div>
  )
}

export function GraphLegend() {
  const items = [
    { label: 'Defended Host', color: '#8d5cfc' },
    { label: 'Crown Jewel', color: '#10b981' },
    { label: 'GCP Compute', color: '#818cf8' },
    { label: 'Network flow', color: '#ab8cff' },
    { label: 'Exposed / Compromised', color: '#f43f5e' },
  ]
  return (
    <div className="flex flex-wrap items-center gap-x-4 gap-y-1 text-[13px] text-ink-300">
      {items.map((it) => (
        <span key={it.label} className="flex items-center gap-1.5">
          <span className="size-2.5 rounded-[3px] border-2" style={{ borderColor: it.color, background: `${it.color}22` }} />
          {it.label}
        </span>
      ))}
      <span className="hidden h-3 w-px bg-ink-700 md:inline-block" />
      <span className="flex items-center gap-1.5">
        <span className="h-0 w-4 border-t-2 border-dashed border-[#f43f5e]" />
        Predicted path link
      </span>
      <span className="flex items-center gap-1.5">
        <span className="h-0 w-4 border-t-2 border-[#3b4975]" />
        Architecture Link
      </span>
    </div>
  )
}
