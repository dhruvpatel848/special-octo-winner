import { Background, Controls, Handle, Position, ReactFlow, type Edge, type Node, type NodeProps } from '@xyflow/react'
import { Activity, ArrowDownRight, ArrowUpRight, Boxes, CircleAlert, Cloud, LockKeyhole, Network, Server, ShieldCheck, Workflow } from 'lucide-react'
import { useEffect, useMemo, useState } from 'react'
import { Link } from 'react-router-dom'
import { Badge } from '@/components/ui/badge'
import { api, ApiError, useApi } from '@/lib/api'
import { setDefenceToken, useDefenceToken } from '@/lib/defence-session'
import { cn } from '@/lib/utils'
import './command.css'
import { useSession } from '@/lib/session'
import { Analytics } from './Analytics'
import { useLocation } from 'react-router-dom'

type Entity = { id: string; label: string; kind: string; criticality: string; status: string }
type Relation = { source: string; target: string; kind: string }
type Topology = { nodes: Entity[]; edges: Relation[]; truncated: boolean }
type Item = { id: string; title: string; state: string; observed_at: string | null; execution: string; href: string }
type Agent = { id: string; label: string; status: string; detail: string; observed_at?: string | null }
type Source = { id: string; label: string; status: string; observed_at: string | null }
export type Snapshot = {
  scope: { mode: 'live' | 'synthetic'; label: string; observed_at: string | null; status: string }
  coverage: { assets: number; services: number }
  protection: { operating_mode: 'observation' | 'legacy_opt_in' | 'reference'; sources: Source[] }
  risk: { open_findings: number; active_detections: number | null }
  activity: { active: null | { id: string; stage: string; status: string; started_at: string; trigger: string | null }; recent: Item[] }
  agents: Agent[]
  topology: Topology
  sandbox: { enabled: boolean }
}
type SandboxObservation = {
  mode: 'sandbox'; frozen: boolean; preauthorized_actions: string[]
  worker?: { status: string; last_success_at: number | null }
  targets: { id: string; service: string; public_access: boolean; service_healthy: boolean }[]
  actions: { id: string; target_id: string; state: string; kind: string; updated_at: number; reason: string | null; verification: { public_access: boolean; service_healthy: boolean; observed_at?: number } | null }[]
}

const number = new Intl.NumberFormat()
const label = (value: string) => value.replaceAll('_', ' ').replaceAll('-', ' ')
function stamp(value: string | number | null) {
  if (value == null) return 'Unobserved'
  const date = new Date(typeof value === 'number' ? value * 1000 : value)
  return Number.isNaN(date.getTime()) ? 'Unobserved' : date.toLocaleTimeString([], { hour: '2-digit', minute: '2-digit', second: '2-digit' })
}
function tone(status: string) {
  if (['escalated', 'failed', 'error', 'compromised'].includes(status)) return 'crit'
  if (['waiting', 'awaiting_approval', 'stale', 'degraded', 'paused', 'blocked', 'compensated', 'scanning'].includes(status)) return 'warn'
  if (['verified', 'pass', 'healthy', 'observing', 'ready'].includes(status)) return 'ok'
  if (['running', 'applying', 'verifying', 'queued'].includes(status)) return 'info'
  return 'neutral'
}

function State({ value }: { value: string }) {
  return <Badge tone={tone(value)} className="capitalize">{value === 'reference' ? 'Synthetic reference' : value === 'compensated' ? 'Rolled back' : label(value)}</Badge>
}

function DetailLink({ to, children }: { to: string; children: React.ReactNode }) {
  return <Link to={to} className="inline-flex items-center gap-1.5 text-xs font-semibold text-ink-200 hover:text-white">
    {children}<ArrowUpRight className="size-3.5 text-info" aria-hidden />
  </Link>
}

function TwinNode({ data, selected }: NodeProps<Node<Entity>>) {
  const Icon = /cloud|network|subnet/i.test(data.kind) ? Cloud : /identity|policy/i.test(data.kind) ? LockKeyhole : /service|workload/i.test(data.kind) ? Boxes : Server
  return <div className={cn('command-node', selected && 'command-node-selected')}>
    <Handle className="!border-0 !bg-ink-500 !size-1.5" type="target" position={Position.Left} />
    <Icon className="size-4 shrink-0 text-info" aria-hidden />
    <div className="min-w-0">
      <div className="truncate text-sm font-semibold">{data.label}</div>
      <div className="truncate text-xs capitalize text-ink-300">{label(data.kind)}</div>
    </div>
    <Handle className="!border-0 !bg-ink-500 !size-1.5" type="source" position={Position.Right} />
  </div>
}
const nodeTypes = { twin: TwinNode }

function Twin({ topology }: { topology: Topology }) {
  const [selection, setSelection] = useState('')
  const selected = topology.nodes.find(node => node.id === selection) ??
    topology.nodes.find(node => node.id.startsWith('service:')) ?? topology.nodes[0]
  const { nodes, edges, relations } = useMemo(() => {
    if (!selected) return { nodes: [], edges: [], relations: [] }
    const relations = topology.edges.filter(edge => edge.source === selected.id || edge.target === selected.id)
    const source = topology.nodes.filter(node => relations.some(edge => edge.source === node.id && edge.target === selected.id)).slice(0, 5)
    const target = topology.nodes.filter(node => !source.includes(node) && relations.some(edge => edge.target === node.id && edge.source === selected.id)).slice(0, 5)
    const rows = Math.max(source.length, target.length)
    const position = (items: Entity[], x: number) => items.map((item, i) => ({
      id: item.id, type: 'twin', position: { x, y: (i + (rows - items.length) / 2) * 78 },
      data: item, draggable: false, selected: item.id === selected.id, ariaLabel: item.label,
    }))
    const nodes: Node<Entity>[] = [...position(source, 0), ...position([selected], 242), ...position(target, 484)]
    const visible = new Set(nodes.map(node => node.id))
    const edges: Edge[] = relations.filter(edge => visible.has(edge.source) && visible.has(edge.target)).map((edge, i) => ({
      id: `${edge.source}:${edge.target}:${i}`, source: edge.source, target: edge.target,
      type: 'smoothstep', label: label(edge.kind),
      labelStyle: { fill: '#ddd0ed', fontSize: 10 }, labelBgStyle: { fill: '#19171c', fillOpacity: 0.96 },
      style: { stroke: '#8e74ba', strokeWidth: 1.5 },
    }))
    return { nodes, edges, relations }
  }, [selected, topology.edges, topology.nodes])
  const nodeNames = new Map(topology.nodes.map(node => [node.id, node.label]))

  return <section className="command-panel" aria-labelledby="twin-heading">
    <div className="command-panel-head">
      <div><h2 id="twin-heading"><Network aria-hidden /> Environment twin</h2><p>{number.format(topology.nodes.length)} entities in this view{topology.truncated ? ' · limited snapshot' : ''}</p></div>
      <DetailLink to="/graph">Full graph</DetailLink>
    </div>
    {selected ? <>
      <div className="command-twin-controls">
        <label className="flex min-w-0 items-center gap-2 text-xs text-ink-300">
          <span className="shrink-0">Focus on</span>
          <select value={selected.id} onChange={event => setSelection(event.target.value)} className="min-w-0 max-w-64 rounded-md border border-ink-600 bg-ink-900 px-2 py-2 text-ink-100">
            {topology.nodes.map(node => <option key={node.id} value={node.id}>{node.label}</option>)}
          </select>
        </label>
        <State value={selected.status} />
      </div>
      <div className="command-twin" data-testid="command-twin" aria-label="Interactive dependency map">
        <ReactFlow key={selected.id} nodes={nodes} edges={edges} nodeTypes={nodeTypes} fitView fitViewOptions={{ padding: 0.2, maxZoom: 1.1 }}
          minZoom={0.2} maxZoom={1.8} nodesDraggable={false} nodesConnectable={false} edgesFocusable={false}
          zoomOnScroll={false} zoomOnDoubleClick={false} panOnScroll={false}
          onNodeClick={(_, node) => setSelection(node.id)}>
          <Background color="#4b394f" gap={22} size={1} />
          <Controls showInteractive={false} position="bottom-right" />
        </ReactFlow>
      </div>
      <details className="command-relationships">
        <summary>Recorded relationships · {relations.length}</summary>
        {relations.length === 0 ? <p>No relationships recorded for this entity.</p> :
          <ul>{relations.map((edge, index) => <li key={index}>{nodeNames.get(edge.source) ?? edge.source} → {nodeNames.get(edge.target) ?? edge.target} · {label(edge.kind)}</li>)}</ul>}
      </details>
    </> : <p className="command-empty">No topology observations are available.</p>}
  </section>
}

function ActivityFeed({ activity }: { activity: Snapshot['activity'] }) {
  return <section className="command-panel" aria-labelledby="activity-heading">
    <div className="command-panel-head">
      <div><h2 id="activity-heading"><Activity aria-hidden /> Defence activity</h2><p>Current workflow and recent evidence</p></div>
      <DetailLink to="/evidence">Evidence</DetailLink>
    </div>
    {activity.active ? <div className="command-active">
      <div className="flex items-center justify-between gap-2"><span className="text-xs font-semibold text-info">Current workflow</span><State value={activity.active.status} /></div>
      <Link className="mt-2 block font-semibold capitalize hover:underline" to="/evidence">{label(activity.active.stage || 'Mission')} <ArrowUpRight className="inline size-3.5" aria-hidden /></Link>
      <p className="mt-1 break-all text-xs text-ink-300">{activity.active.id} · {stamp(activity.active.started_at)}{activity.active.trigger ? ` · ${label(activity.active.trigger)}` : ''}</p>
    </div> : <div className="command-idle"><Activity aria-hidden /><p>No active workflow in this scope.</p></div>}
    {activity.recent.length === 0 ? <p className="command-empty">No recent defence evidence has been recorded.</p> : <ol className="command-timeline">
      {activity.recent.slice(0, 5).map(item => <li key={item.id}>
        <div className="flex flex-wrap items-center justify-between gap-2"><span className="font-mono text-xs text-ink-300">{stamp(item.observed_at)} · {label(item.execution)}</span><State value={item.state} /></div>
        <Link to={item.href} className="mt-1.5 block break-words text-sm leading-5">{item.title}</Link>
      </li>)}
    </ol>}
  </section>
}

function ScopeComposition({ topology }: { topology: Topology }) {
  const counts = new Map<string, number>()
  for (const node of topology.nodes) counts.set(node.kind, (counts.get(node.kind) ?? 0) + 1)
  const kinds = [...counts].sort((a, b) => b[1] - a[1] || a[0].localeCompare(b[0]))
  const leading = kinds[0]?.[1] || 1
  const shown = kinds.slice(0, 5)
  const remaining = kinds.slice(5).reduce((sum, [, count]) => sum + count, 0)

  return <section className="command-panel" aria-labelledby="composition-heading">
    <div className="command-panel-head">
      <div><h2 id="composition-heading"><Boxes aria-hidden /> Scope composition</h2><p>Entities in the current topology view</p></div>
      <DetailLink to="/assets">Inventory</DetailLink>
    </div>
    {shown.length ? <ul className="command-composition">
      {shown.map(([kind, count]) => <li key={kind}>
        <span>{label(kind)}</span><div className="command-meter" aria-hidden><div style={{ width: `${count / leading * 100}%` }} /></div><strong>{number.format(count)}</strong>
      </li>)}
      {remaining > 0 && <li className="command-composition-more">Other entity types <strong>{number.format(remaining)}</strong></li>}
    </ul> : <p className="command-empty">No entity records available.</p>}
  </section>
}

const actionTitle = (kind: string) =>
  kind === 'recover_private_service' ? 'Private service recovery' :
    kind === 'close_public_access' ? 'Public access closure' : label(kind)

function SandboxStatus() {
  const token = useDefenceToken()
  const [observation, setObservation] = useState<SandboxObservation | null>(null)
  const [error, setError] = useState(false)
  useEffect(() => {
    if (!token) return
    const controller = new AbortController()
    let busy = false
    async function refresh() {
      if (busy || document.hidden) return
      busy = true
      try {
        const snapshot = await api<SandboxObservation>('/api/defence', {
          headers: { Authorization: `Bearer ${token}` }, cache: 'no-store',
          signal: AbortSignal.any([controller.signal, AbortSignal.timeout(6000)]),
        })
        if (!controller.signal.aborted && snapshot.mode === 'sandbox') {
          setObservation(snapshot)
          setError(false)
        }
      } catch (failure) {
        if (!controller.signal.aborted) {
          if (failure instanceof ApiError && [401, 403, 404].includes(failure.status)) setDefenceToken('')
          setError(true)
        }
      } finally { busy = false }
    }
    void refresh()
    const timer = window.setInterval(refresh, 2500)
    return () => { controller.abort(); window.clearInterval(timer) }
  }, [token])

  const snapshot = token && !error ? observation : null
  const latest = snapshot?.actions[0]
  return <section className="command-panel" aria-labelledby="sandbox-heading">
    <div className="command-panel-head">
      <div><h2 id="sandbox-heading"><ShieldCheck aria-hidden /> Sandbox defence</h2><p>Synthetic execution evidence</p></div>
      <DetailLink to="/defence">Sandbox console</DetailLink>
    </div>
    {snapshot ? <div className="px-4 py-4">
      <div className="flex flex-wrap items-center gap-2">
        <State value={snapshot.frozen ? 'paused' : snapshot.worker?.status ?? 'unknown'} />
        <span className="text-xs text-ink-300">Worker last succeeded {stamp(snapshot.worker?.last_success_at ?? null)}</span>
      </div>
      {snapshot.preauthorized_actions.length > 0 && (
        <p className="mt-2 text-xs text-ink-300">Preauthorized · {snapshot.preauthorized_actions.map(actionTitle).join(', ')}</p>
      )}
      {latest ? <div className="mt-3 border-t border-ink-700 pt-3">
        <div className="flex flex-wrap items-center justify-between gap-2">
          <p className="font-semibold">{actionTitle(latest.kind)}</p>
          <State value={latest.state} />
        </div>
        <p className="mt-1 text-sm text-ink-300">{latest.reason || label(latest.state)} · {stamp(latest.updated_at)}</p>
        {latest.state === 'verified' && latest.verification && (
          <p className="mt-2 text-xs text-ok">
            Public access {latest.verification.public_access ? 'enabled' : 'closed'} · private service {latest.verification.service_healthy ? 'healthy' : 'unhealthy'}
            {latest.verification.observed_at != null && ` · Readback ${stamp(latest.verification.observed_at)}`}
          </p>
        )}
      </div> : <p className="mt-3 text-sm text-ink-300">No sandbox actions recorded.</p>}
    </div> : <p className="command-empty">{error ? 'Sandbox evidence is unavailable.' : token ? 'Reading sandbox evidence…' : 'Connect in the sandbox console to observe its policy and readback.'}</p>}
  </section>
}

function EvidenceReports({items}:{items:Item[]}) {
  function exportItems(rows:Item[]) {
    const url=URL.createObjectURL(new Blob([JSON.stringify(rows,null,2)],{type:'application/json'}))
    const link=document.createElement('a')
    link.href=url
    link.download='recent-evidence.json'
    link.click()
    setTimeout(()=>URL.revokeObjectURL(url),3000)
  }
  return <section className="analytics reports">
    <div className="greeting">
      <h2 className="text-3xl">Recent evidence</h2>
      {!!items.length && <button className="glass-action" onClick={()=>exportItems(items)}>Export evidence</button>}
    </div>
    <div className="analytics-grid">
      {items.map(item=><article key={item.id} className="tile incident">
        <header><h2>{item.title}</h2><State value={item.state}/></header>
        <p>{label(item.execution)} · {item.observed_at ?? 'Unobserved'}</p>
        <footer className="flex justify-between"><DetailLink to={item.href}>View evidence</DetailLink><button onClick={()=>exportItems([item])}>Download</button></footer>
      </article>)}
      {!items.length && <p>No recent defence evidence has been recorded.</p>}
    </div>
  </section>
}

export default function Command() {
  const { data, error, reload } = useApi<Snapshot>('/api/command', ['asset', 'service', 'graph', 'mission', 'detection', 'evidence', 'registry', 'settings', 'reset', 'hello'], 650)
  useEffect(() => {
    const timer = window.setInterval(() => { if (!document.hidden) void reload() }, 12_000)
    return () => window.clearInterval(timer)
  }, [reload])

  const {production}=useSession()
  const reports = useLocation().pathname === "/reports"
  const synthetic = data?.scope.mode === 'synthetic'
  const unknown = Boolean(error || !data || ['stale', 'unknown', 'scanning'].includes(data.scope.status))
  const findings = data?.risk.open_findings
  const detected = error ? null : data?.risk.active_detections
  const posture = unknown ? 'Posture unconfirmed' : synthetic ? 'Reference data only' :
    findings || detected ? 'Risk observed' : detected === null ? 'Detection status unknown' : 'No open risk reported'

  return <div className="command-page" data-testid="command">
    <section className={data && !unknown ? "sr-only" : "command-hero"} aria-labelledby="command-title">
      <div className="command-hero-copy">
        {data && (!synthetic || error) && <State value={error ? 'stale' : data.scope.status} />}
        <h1 id="command-title">Defence command</h1>
        <p>{data ? data.scope.label : error ? 'Workspace evidence is unavailable.' : 'Reading workspace evidence…'}</p>
      </div>
      <div className="command-posture">
        <span className="flex items-center gap-2 text-xs font-semibold text-ink-300"><ShieldCheck className="size-4 text-accent" aria-hidden /> Current posture</span>
        <strong>{posture}</strong>
        <span className="text-xs text-ink-300">
          {data?.scope.observed_at ? `Observed ${stamp(data.scope.observed_at)}` : 'No live observation'}
        </span>
      </div>
    </section>
    {error && <div role="alert" className="rounded-lg border border-warn/50 bg-warn/10 p-3 text-sm text-warn">Current evidence could not be refreshed. {data && 'Showing the last received snapshot.'} <button onClick={() => void reload()} className="ml-2 font-semibold underline">Retry</button></div>}
    {data && <Analytics key={data.scope.mode} reports={reports} snapshot={data} />}
    {reports && data && <EvidenceReports items={data.activity.recent} />}
    {data && !reports && <>
      <div className="command-layout">
        <Twin topology={data.topology} />
        <div className="grid min-w-0 gap-4">
          {!production && data.sandbox.enabled && <SandboxStatus />}
          <ActivityFeed activity={data.activity} />
          <ScopeComposition topology={data.topology} />
        </div>
      </div>
      <div className="command-layout command-lower">
        <section className="command-panel" aria-labelledby="health-heading">
          <div className="command-panel-head"><div><h2 id="health-heading"><Workflow aria-hidden /> System health</h2><p>Source status and reported capability</p></div><DetailLink to="/agents">Agents</DetailLink></div>
          <div className="command-health">
            {data.protection.sources.map(source => <div key={source.id}>
              <div><p>{source.label}</p><span>Observation {stamp(source.observed_at)}</span></div><State value={source.status} />
            </div>)}
            {data.agents.filter(agent => !data.protection.sources.some(source => source.label === agent.label)).map(agent => <div key={agent.id}>
              <div><p>{agent.label}</p><span>{agent.detail}{agent.observed_at && ` · ${stamp(agent.observed_at)}`}</span></div><State value={agent.status} />
            </div>)}
            {!data.agents.length && !data.protection.sources.length && <p>No health evidence reported.</p>}
          </div>
        </section>
        <div className="grid min-w-0 content-start gap-4">
          <section className="command-panel" aria-labelledby="evidence-limits">
            <div className="command-panel-head"><div><h2 id="evidence-limits"><CircleAlert aria-hidden /> Protection boundaries</h2><p>{data.protection.operating_mode === 'observation' ? 'Read-only observation' : data.protection.operating_mode === 'legacy_opt_in' ? 'Local legacy execution enabled' : 'Synthetic reference workflows'}</p></div></div>
            <p className="px-4 py-3 text-sm text-ink-300">Verified prevention is unmeasured in this scope.</p>
            <div className="flex flex-wrap items-center gap-4 border-t border-ink-700/60 px-4 py-3"><DetailLink to="/settings">Policy and settings</DetailLink><DetailLink to="/approvals">Exceptions</DetailLink><ArrowDownRight className="ml-auto hidden size-4 text-ink-500 sm:block" aria-hidden /></div>
          </section>
        </div>
      </div>
    </>}
  </div>
}
