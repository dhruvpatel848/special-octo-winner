import { usePermissions } from '@/lib/session'
import {
  ArrowRight, Bot, CheckCircle2, Crosshair, Download, Loader2,
  Radar, RefreshCw, Sparkles, Trash2, Workflow, Zap, Gauge,
} from 'lucide-react'
import * as React from 'react'
import { useNavigate } from 'react-router-dom'
import { AssetDrawer } from '@/components/AssetDrawer'
import { LiveChart, type Series } from '@/components/charts/LiveChart'
import { DiagnosticOverview, AccessReview } from '@/components/Diagnostics'
import { SeverityBadge, StatusBadge } from '@/components/domain'
import { Badge } from '@/components/ui/badge'
import { Button } from '@/components/ui/button'
import { Card, CardBody, CardHeader } from '@/components/ui/card'
import { ErrorState, Skeleton } from '@/components/ui/misc'
import { Switch } from '@/components/ui/switch'
import { api, downloadReport, useApi } from '@/lib/api'
import { hydrateMetrics, useLive } from '@/lib/live'
import { useMission } from '@/lib/mission'
import { cn } from '@/lib/utils'

const CPU: Series[] = [{ key: 'cpu', label: 'CPU' }]
const MEM: Series[] = [{ key: 'mem', label: 'Memory' }]
const NET: Series[] = [{ key: 'rx_kbps', label: 'Received' }, { key: 'tx_kbps', label: 'Sent' }]
const TCP: Series[] = [{ key: 'established', label: 'Established' }, { key: 'syn_sent', label: 'Connecting (SYN)' }]

const LIFECYCLE = [
  { key: 'asset_discovery', label: 'Discover' },
  { key: 'orchestrator', label: 'Monitor' },
  { key: 'threat_detection', label: 'Identify Threat' },
  { key: 'dependency_analysis', label: 'Attack CI' },
  { key: 'containment', label: 'Contain' },
  { key: 'patching', label: 'Patch' },
  { key: 'recovery', label: 'Recover' },
  { key: 'assurance', label: 'Validate' },
  { key: 'agent_factory', label: 'Evolve' },
]

type DomainTab = 'overview' | 'endpoint' | 'cloud' | 'attack_ci' | 'agents'

export default function Dashboard() {
  const {production,operate}=usePermissions()
  const nav = useNavigate()
  const { mission } = useMission()
  const stages = useLive((s) => s.stages)
  const [tab, setTab] = React.useState<DomainTab>('overview')
  const [selAsset, setSelAsset] = React.useState<string | null>(null)
  const [syncingGcp, setSyncingGcp] = React.useState(false)
  const [synthesizing, setSynthesizing] = React.useState(false)

  const { data: d, error, reload } = useApi<any>(
    '/api/soc/executive',
    ['asset', 'service', 'mission', 'evidence', 'approval', 'reset', 'registry', 'detection', 'emulation', 'alert', 'settings', 'graph'],
    500,
  )

  React.useEffect(() => {
    const refresh = () => { if (!document.hidden) void reload() }
    const timer = window.setInterval(refresh, 60000)
    document.addEventListener('visibilitychange', refresh)
    return () => {
      window.clearInterval(timer)
      document.removeEventListener('visibilitychange', refresh)
    }
  }, [reload])

  React.useEffect(() => {
    if (d?.host_live) hydrateMetrics(300)
  }, [Boolean(d?.host_live)])

  if (error) return <ErrorState message={error} onRetry={reload} />
  if (!d) {
    return (
      <div className="space-y-4" data-testid="dashboard">
        <div className="grid gap-3 md:grid-cols-3 2xl:grid-cols-6">
          {Array.from({ length: 6 }).map((_, i) => <Skeleton key={i} className="h-24" />)}
        </div>
        <div className="grid gap-4 xl:grid-cols-3">
          {Array.from({ length: 3 }).map((_, i) => <Skeleton key={i} className="h-72" />)}
        </div>
      </div>
    )
  }

  const k = d.kpis
  const hostLive = d.host_live
  const adap = d.adaptive
  const ap = d.attack_paths

  const handleGcpSync = async () => {
    setSyncingGcp(true)
    try {
      await api('/api/discovery/gcp/sync', { method: 'POST' })
      reload()
    } finally {
      setSyncingGcp(false)
    }
  }

  const handleSynthesize = async () => {
    setSynthesizing(true)
    try {
      await api('/api/agents/synthesize', { method: 'POST', json: {} })
      reload()
    } finally {
      setSynthesizing(false)
    }
  }

  return (
    <div className="space-y-4" data-testid="dashboard">
      <div className="flex flex-wrap items-center justify-between gap-4 pb-2">
        <div>
          <h1 className="text-3xl font-medium tracking-tight">Security <span className="text-white/55">diagnostics</span></h1>
          <p className="mt-1 text-sm text-ink-300">{k.assets_total} assets · Updated {new Date(d.snapshot_at + (d.snapshot_at.endsWith("Z")?"":"Z")).toLocaleTimeString()}</p>
        </div>
        <div className="flex flex-wrap items-center gap-1.5">
          {([
            ['overview', 'Overview'],
            ['endpoint', 'Endpoint Security'],
            ['cloud', 'Cloud access'],
            ['attack_ci', 'Attack paths'],
            ['agents', 'Adaptive Agents'],
          ] as [DomainTab, string][]).map(([id, label]) => (
            <button
              key={id}
              type="button"
              aria-pressed={tab===id} onClick={() => setTab(id)}
              className={cn(
                'cursor-pointer rounded-lg px-2.5 py-1.5 text-[13px] font-medium transition-all',
                tab === id
                  ? 'bg-accent/20 text-ink-100 border border-accent/40 shadow-[0_0_12px_rgba(139,92,246,0.2)]'
                  : 'text-ink-300 hover:bg-ink-800 hover:text-ink-100',
              )}
            >
              {label}
            </button>
          ))}
          {operate && d.gcp?.enabled && (
            <Button size="sm" variant="outline" disabled={syncingGcp} onClick={handleGcpSync} className="ml-1 h-7 text-[11px]">
              <RefreshCw className={cn('size-3', syncingGcp && 'animate-spin')} />
              {syncingGcp ? 'Syncing…' : 'Sync GCP'}
            </Button>
          )}
          {(mission?.id || d.missions?.[0]?.id) && (
            <Button
              size="sm"
              variant="secondary"
              onClick={() => downloadReport((mission?.id ?? d.missions[0].id), 'html')}
              className="h-7 text-[11px]"
              data-testid="dashboard-export-report"
            >
              <Download className="size-3" />Export Report
            </Button>
          )}
        </div>
      </div>

      {!production && (
      <div className="flex flex-wrap items-center justify-between gap-2 rounded-xl border border-ink-800 bg-ink-900/75 px-3.5 py-2">
        <div className="flex items-center gap-2 text-[11px] font-semibold uppercase tracking-wider text-accent">
          <Workflow className="size-3.5" />
          <span>Core Lifecycle</span>
        </div>
        <div className="flex flex-wrap items-center gap-1 text-[11px]">
          {LIFECYCLE.map((st, idx) => {
            const stStatus = stages[st.key]?.status
            const active = stStatus === 'running'
            const done = stStatus === 'completed'
            return (
              <React.Fragment key={st.key}>
                <button
                  type="button"
                  onClick={() => nav(production?'/evidence':'/mission')}
                  className={cn(
                    'cursor-pointer rounded-md border px-2 py-0.5 font-medium transition-colors',
                    active
                      ? 'border-accent bg-accent/20 text-ink-100 pulse-ring'
                      : done
                        ? 'border-ok/40 bg-ok/10 text-ok'
                        : 'border-ink-750 bg-ink-850/80 text-ink-300 hover:border-ink-600 hover:text-ink-100',
                  )}
                >
                  {st.label}
                </button>
                {idx < LIFECYCLE.length - 1 && <ArrowRight className="size-3 text-ink-500" />}
              </React.Fragment>
            )
          })}
        </div>
        <div className="flex items-center gap-2 text-[11px]">
          <Badge tone="violet">{adap.posture_mode.replace('_', ' ')}</Badge>
          <span className="font-mono text-ink-400">conf≥{adap.adaptive_confidence_threshold}</span>
        </div>
      </div>

      )}
      {tab==='overview'&&<DiagnosticOverview data={d} select={setSelAsset} access={()=>setTab('cloud')} endpoint={()=>setTab('endpoint')}/>}
      {tab==='cloud'&&<AccessReview sources={d.cloud_access}/>}
      {tab==='attack_ci'&&<AttackCiQuickView ap={ap} onSelect={setSelAsset} onOpenGraph={()=>nav('/graph')}/>}
      {tab==='agents'&&<AdaptiveAgentsQuickView adap={adap} onSynthesize={handleSynthesize} busy={synthesizing} onOpenAgents={()=>nav('/agents')}/>}
      {tab==='endpoint'&&!hostLive&&<p className="rounded-xl bg-ink-900 p-6">Endpoint telemetry is unavailable. Check the host collector in Settings.</p>}
      {tab==='endpoint'&&hostLive&&(
        <div className="space-y-4">
          {!production&&hostLive.monitor&&<MonitorToggle mon={hostLive.monitor} onReload={reload}/>}
          <div className="space-y-4 min-w-0">
            <Card className="bg-[#171717] border-ink-750/90">
              <CardHeader
                title={`Live Endpoint Telemetry · ${hostLive.host.hostname}`}
                subtitle={`${hostLive.host.os} · ${hostLive.host.primary_ip} · ${hostLive.host.cpus} vCPU · ${hostLive.host.memory_gb} GB · sampled every 1s`}
                icon={<Radar />}
                actions={
                  hostLive.workload?.enabled !== false && <Badge tone={hostLive.workload.up ? 'ok' : 'crit'}>
                    Operations Portal {hostLive.workload.up ? 'UP' : 'DOWN'}
                  </Badge>
                }
              />
              <CardBody className="grid gap-x-7 gap-y-5 md:grid-cols-2 2xl:grid-cols-4">
                <LiveChart title="CPU utilisation" series={CPU} unit="%" max={100} />
                <LiveChart title="Memory in use" series={MEM} unit="%" max={100} />
                <LiveChart title="Network throughput" series={NET} unit="KB/s" floor={4} area={false} now={(s) => `${(s.rx_kbps + s.tx_kbps).toFixed(1)} KB/s`} />
                <LiveChart title="TCP connections" series={TCP} unit="" floor={10} area={false} now={(s) => `${s.established} open`} />
              </CardBody>
            </Card>

          </div>

          {!production && hostLive.emulation?.catalogue && <AttackLab hostLive={hostLive} onChange={reload} />}
        </div>
      )}

      {/* Active Mission Banner if running */}
      {!production && mission && ['running', 'awaiting_approval'].includes(mission.status) && (
        <div className="flex flex-wrap items-center justify-between gap-3 rounded-xl border border-accent/40 bg-accent/10 px-4 py-3 text-xs">
          <div className="flex items-center gap-2">
            <Loader2 className="size-4 animate-spin text-accent" />
            <span className="font-semibold text-ink-100">Active Autonomous Mission {mission.id}</span>
            <StatusBadge value={mission.status} />
            <span className="text-ink-300">Current stage: {mission.stage}</span>
          </div>
          <Button size="sm" onClick={() => nav(production?'/evidence':'/mission')}>Open Mission Control →</Button>
        </div>
      )}

      <AssetDrawer assetId={selAsset} onClose={() => setSelAsset(null)} />
    </div>
  )
}

function MonitorToggle({ mon, onReload }: { mon: any; onReload: () => void }) {
  const [busy, setBusy] = React.useState(false)
  return (
    <label className="flex items-center gap-2 rounded-lg border border-ink-750 bg-ink-900/70 px-2.5 py-1.5 text-[11px] text-ink-200">
      <span>Auto-Response</span>
      <Switch
        checked={!!mon.auto_response}
        disabled={busy || !mon.legacy_host_writes}
        aria-label="Autonomous response"
        onCheckedChange={async (v) => {
          setBusy(true)
          try {
            await api('/api/settings', { method: 'POST', json: { auto_response: v } })
            onReload()
          } finally {
            setBusy(false)
          }
        }}
      />
    </label>
  )
}

function AttackCiQuickView({ ap, onSelect, onOpenGraph }: { ap: any; onSelect: (id: string) => void; onOpenGraph: () => void }) {
  return (
    <Card className="border-crit/30 bg-[#171717]">
      <CardHeader
        title="Attack Path Intelligence & Active CI Validation"
        subtitle="Multi-hop kill-chain prediction, chokepoint leverage scoring, and non-destructive CI checks"
        icon={<Zap />}
        actions={<Button size="sm" onClick={onOpenGraph}>Full Interactive Graph →</Button>}
      />
      <CardBody className="grid gap-4 lg:grid-cols-2">
        <div className="space-y-2">
          <div className="text-xs font-semibold text-ink-200">Predicted Multi-Hop Attack Paths</div>
          {(ap.paths ?? []).slice(0, 4).map((p: any) => (
            <div key={p.id} className="rounded-lg border border-ink-750 bg-ink-900/60 p-2.5 text-xs">
              <div className="flex items-center justify-between gap-2">
                <span className="font-mono font-semibold text-ink-100">{p.id} · {p.node_names.join(' → ')}</span>
                <SeverityBadge value={p.severity} />
              </div>
              <div className="mt-1 text-[11px] text-ink-400">Fix: {p.recommended_break}</div>
            </div>
          ))}
        </div>
        <div className="space-y-2">
          <div className="text-xs font-semibold text-ink-200">Live Attack CI Validation Probes</div>
          {(ap.ci_validations ?? []).map((v: any, idx: number) => (
            <div
              key={idx}
              onClick={() => onSelect(v.ci_id)}
              className="cursor-pointer rounded-lg border border-ink-750 bg-ink-900/60 p-2.5 text-xs hover:border-ink-600"
            >
              <div className="flex items-center justify-between gap-2">
                <span className="font-semibold text-ink-100">{v.ci_name} — {v.check}</span>
                <Badge tone={v.verdict === 'HARDENED' ? 'ok' : 'crit'}>{v.verdict}</Badge>
              </div>
              <div className="mt-1 font-mono text-[11px] text-ink-400">{v.technique} · {v.detail}</div>
            </div>
          ))}
        </div>
      </CardBody>
    </Card>
  )
}

function AdaptiveAgentsQuickView({
  adap,
  onSynthesize,
  busy,
  onOpenAgents,
}: {
  adap: any
  onSynthesize: () => void
  busy: boolean
  onOpenAgents: () => void
}) {
  const {production}=usePermissions()
  return (
    <Card className="border-violet/40 bg-[#171717]">
      <CardHeader
        title="Agent coverage"
        subtitle={`${adap.core_agents_active} active specialist agents · ${adap.generated_specialists_active} factory-synthesized agents · parse coverage ${adap.telemetry_parse_coverage}%`}
        icon={<Bot />}
        actions={
          <div className="flex items-center gap-2">
            {!production && <Button size="sm" disabled={busy} onClick={onSynthesize}>
              <Sparkles className="size-3.5" />
              {busy ? 'Synthesizing & Sandbox Testing…' : 'Synthesize Specialist Agent'}
            </Button>}
            <Button size="sm" variant="ghost" onClick={onOpenAgents}>Agent Studio →</Button>
          </div>
        }
      />
      <CardBody className="grid gap-3 md:grid-cols-3">
        <div className="rounded-lg border border-ink-750 bg-ink-900/60 p-3 text-xs">
          <div className="text-ink-400">Self-Adaptive Posture</div>
          <div className="mt-1 font-mono text-base font-bold text-violet">{adap.posture_mode}</div>
          <div className="mt-1 text-ink-400">Dynamic threshold: <span className="font-mono text-ink-100">{adap.adaptive_confidence_threshold}</span> · Scan {adap.scan_cadence_s}s</div>
        </div>
        <div className="rounded-lg border border-ink-750 bg-ink-900/60 p-3 text-xs">
          <div className="text-ink-400">Detected Capability Gaps</div>
          {adap.capability_gaps.length ? (
            <ul className="mt-1 space-y-1 text-warn">
              {adap.capability_gaps.map((g: any) => <li key={g.id}>• {g.title} → <span className="font-mono">{g.recommended_agent}</span></li>)}
            </ul>
          ) : (
            <div className="mt-1 flex items-center gap-1.5 text-ok"><CheckCircle2 className="size-4" />No capability gaps reported</div>
          )}
        </div>
        <div className="rounded-lg border border-ink-750 bg-ink-900/60 p-3 text-xs">
          <div className="text-ink-400">Active Generated Specialists</div>
          <div className="mt-1 flex flex-wrap gap-1.5">
            {adap.generated_names.length ? adap.generated_names.map((n: string) => (
              <Badge key={n} tone="ok">{n}</Badge>
            )) : <span className="text-ink-400">No active specialists reported</span>}
          </div>
        </div>
      </CardBody>
    </Card>
  )
}

function AttackLab({ hostLive, onChange }: { hostLive: any; onChange: () => void }) {
  const [busy, setBusy] = React.useState<string | null>(null)
  const [err, setErr] = React.useState<string | null>(null)
  useLive((s) => s.emulation.length)
  const emu = hostLive.emulation
  const steps: any[] = emu.steps ?? []
  const done = new Map(steps.map((s: any) => [s.id, s]))
  const running = emu.status === 'running'
  const run = async (label: string, path: string, json?: any) => {
    setBusy(label)
    setErr(null)
    try {
      await api(path, { method: 'POST', json: json ?? {} })
      onChange()
    } catch (e) {
      setErr((e as Error).message)
    } finally {
      setBusy(null)
    }
  }
  return (
    <Card className="border-crit/25 bg-[#171717]">
      <CardHeader
        title="Attack Lab · Workspace Adversary Emulation"
        subtitle="Runs a safe, reversible 7-stage attack chain on this workspace for autonomous validation"
        icon={<Crosshair className="text-crit" />}
        actions={emu.status && emu.status !== 'idle' ? <StatusBadge value={emu.status === 'cleaned' ? 'closed' : emu.status} /> : undefined}
      />
      <CardBody className="space-y-3">
        <ol className="space-y-1">
          {emu.catalogue.map((c: any, i: number) => {
            const s = done.get(c.id)
            const active = running && !s && i === steps.length
            return (
              <li key={c.id} className={cn('flex items-start gap-2.5 rounded-md px-2 py-1 text-[12px] transition-colors duration-500', s && 'bg-crit/[0.08]')}>
                <span className={cn('mt-0.5 grid size-4 shrink-0 place-items-center rounded-full border text-[9px] font-semibold',
                  s ? 'border-crit/60 bg-crit/20 text-crit' : active ? 'border-warn text-warn' : 'border-ink-600 text-ink-500')}>
                  {active ? <Loader2 className="size-2.5 animate-spin" /> : i + 1}
                </span>
                <div className="min-w-0 flex-1">
                  <div className={cn(s ? 'text-ink-100 font-medium' : 'text-ink-300')}>{c.title}</div>
                  <div className="text-[10.5px] text-ink-500">{c.tactic} · {c.technique}{s ? ` · ${s.detail}` : ''}</div>
                </div>
              </li>
            )
          })}
        </ol>
        <div className="flex flex-wrap items-center gap-2">
          <Button variant="danger" disabled={!!busy || running} onClick={() => run('start', '/api/emulation/start', { pace_s: 2.5 })} data-testid="emulation-start">
            {busy === 'start' || running ? <Loader2 className="animate-spin" /> : <Crosshair />}
            {running ? 'Attack in progress…' : 'Launch attack emulation'}
          </Button>
          <Button variant="ghost" disabled={!!busy || running} onClick={() => run('clean', '/api/emulation/cleanup')}>
            <Trash2 />{busy === 'clean' ? 'Cleaning…' : 'Clean up'}
          </Button>
          {emu.implant_alive && <Badge tone="crit">implant active</Badge>}
          {err && <span className="text-xs text-crit">{err}</span>}
        </div>
        <div className="flex items-start gap-2 rounded-md border border-ink-750 bg-ink-900/60 px-3 py-2 text-[11px] text-ink-400">
          <Gauge className="mt-0.5 size-3.5 shrink-0 text-accent" />
          {hostLive.monitor.auto_response
            ? 'Autonomous response ON: monitor correlates detections and launches the 9-stage self-healing mission automatically (HP-003 still gates process termination).'
            : 'Autonomous response OFF: click "Run defense sweep" in the top bar to trigger the mission.'}
        </div>
      </CardBody>
    </Card>
  )
}
