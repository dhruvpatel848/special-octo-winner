import { Activity, Boxes, CircleDot, Download, ExternalLink, FileCode2, Gauge, Share2, Workflow } from 'lucide-react'
import * as React from 'react'
import { AssetDrawer } from '@/components/AssetDrawer'
import { EnterpriseGraph, GraphLegend } from '@/components/EnterpriseGraph'
import { InsightBlock, LiveFeed, PendingApprovals, RecoveryClock, ServiceHealth, ToolList } from '@/components/mission/Widgets'
import { WorkflowGraph } from '@/components/mission/Workflow'
import { ExecBadge, JsonView, StatusBadge, VerdictBadge } from '@/components/domain'
import { Badge } from '@/components/ui/badge'
import { Button } from '@/components/ui/button'
import { Card, CardBody, CardHeader } from '@/components/ui/card'
import { MissionControls } from '@/components/mission/Controls'
import { downloadReport, openReportTab } from '@/lib/api'
import { useLive } from '@/lib/live'
import { useIsLive, useMission, useStages } from '@/lib/mission'
import { cn, fmtSecs, titleCase } from '@/lib/utils'

const STATE_KEY: Record<string, string> = {
  orchestrator: 'plan', asset_discovery: 'discovery', threat_detection: 'threats', dependency_analysis: 'impact', policy_check: 'policy',
  containment_approval: 'approvals', containment: 'containment', patching: 'patching', recovery: 'recovery', restart: 'restart',
  assurance: 'assurance', agent_factory: 'factory', agent_approval: 'activation', agent_registration: 'activation', improvement: 'improvement',
}

export function useStageStatuses() {
  const { mission } = useMission()
  const STAGES = useStages()
  const stages = useLive((s) => s.stages)
  const liveId = useLive((s) => s.missionId)
  return React.useMemo(() => {
    const out: Record<string, string> = {}
    if (!mission || (liveId && liveId !== mission.id)) return out
    for (const s of STAGES) {
      const st = stages[s.id]?.status
      if (st) out[s.id] = st === 'running' ? 'running' : st
    }
    const running = Object.entries(out).find(([, v]) => v === 'running')?.[0]
    if (running && mission.status === 'awaiting_approval') out[running] = 'waiting'
    if (running && mission.status === 'paused') out[running] = 'paused'
    if (['completed', 'blocked', 'cancelled', 'failed'].includes(mission.status)) {
      for (const s of STAGES) if (!out[s.id]) out[s.id] = 'skipped'
      if (running) out[running] = mission.status === 'cancelled' ? 'skipped' : out[running]
    }
    return out
  }, [stages, mission, liveId, STAGES])
}

function Elapsed({ start, end, running }: { start: string; end?: string | null; running: boolean }) {
  const [now, setNow] = React.useState(Date.now())
  React.useEffect(() => {
    if (!running) return
    const t = window.setInterval(() => setNow(Date.now()), 500)
    return () => window.clearInterval(t)
  }, [running])
  const s = (((end ? new Date(end).getTime() : now) - new Date(start).getTime()) / 1000)
  return <>{fmtSecs(Math.max(0, s))}</>
}

export default function MissionControl() {
  const { mission, system } = useMission()
  const statuses = useStageStatuses()
  const audit = useLive((s) => s.audit)
  const tools = useLive((s) => s.tools)
  const clock = useLive((s) => s.clock)
  const [selected, setSelected] = React.useState<string | null>(null)
  const [filter, setFilter] = React.useState('all')
  const [asset, setAsset] = React.useState<string | null>(null)
  const STAGES = useStages()
  const live = useIsLive()

  const current = Object.entries(statuses).find(([, v]) => ['running', 'waiting', 'paused'].includes(v))?.[0] ?? null
  const done = !!mission && ['completed', 'blocked', 'failed'].includes(mission.status)
  const focus = selected ?? current ?? (done ? (statuses.assurance === 'completed' ? 'assurance' : statuses.recovery === 'blocked' ? 'recovery' : 'policy_check') : null)
  const simMinute = clock?.sim_minute ?? mission?.sim_recovery_minutes ?? 0
  const state = mission?.state ?? {}
  const completed = Object.values(statuses).filter((v) => v === 'completed').length
  const recoveryBlocked = state.recovery?.blocked
  const running = !!mission && ['running', 'awaiting_approval', 'paused'].includes(mission.status)
  const scenario = mission ? system?.scenarios?.[mission.scenario] : null
  const trigger = mission?.summary?.trigger

  if (!mission) {
    return (
      <Card className="mx-auto mt-10 max-w-2xl" data-testid="mission-lab">
        <CardBody className="py-10 text-center">
          <Workflow className="mx-auto size-10 text-accent" />
          <h2 className="mt-3 text-lg font-semibold">Mission Control · Live agentic workflow</h2>
          <p className="mx-auto mt-1 max-w-md text-sm text-ink-400">{live ? 'The host monitor observes this machine. The legacy host write setting controls whether a local sweep can execute.' : 'Launch a demonstration mission against the local sandbox.'}</p>
          <div className="mt-5 flex justify-center"><MissionControls /></div>
        </CardBody>
      </Card>
    )
  }

  const stageTools = tools.filter((t) => t.stage === focus)
  const stageState = focus ? state[STATE_KEY[focus]] : null
  const stageMeta = STAGES.find((s) => s.id === focus)

  return (
    <div className="space-y-4" data-testid="mission-control">
      <Card className="px-4 py-3"><MissionControls /></Card>
      {/* header strip */}
      <div className="grid gap-4 xl:grid-cols-[1fr_auto]">
        <Card>
          <div className="flex flex-wrap items-center gap-x-6 gap-y-3 px-5 py-4">
            <div className="min-w-0 flex-1">
              <div className="flex flex-wrap items-center gap-2">
                <h1 className="text-lg font-semibold tracking-tight">{scenario?.title ?? titleCase(mission.scenario)}</h1>
                <StatusBadge value={mission.status} />
                {mission.outcome && mission.outcome !== mission.status && <StatusBadge value={mission.outcome} dot={false} />}
                {state.assurance && <VerdictBadge value={state.assurance.overall} />}
              </div>
              <p className="mt-1 max-w-3xl text-[13px] text-ink-400">{live ? (trigger?.source === 'monitor' ? `Launched autonomously by the host monitor after ${trigger.findings?.length ?? 0} correlated detections.` : 'Operator-initiated defense sweep of this machine.') : scenario?.description}</p>
              {mission.summary?.injection && (
                <div className="mt-2 flex flex-wrap gap-1.5">
                  {mission.summary.injection.map((n: string, i: number) => <Badge key={i} tone={live ? 'crit' : 'neutral'} title={live ? 'Detection that triggered this mission' : 'Synthetic attack injection'}>{live ? '◉' : '⚑'} {n}</Badge>)}
                </div>
              )}
            </div>
            <div className="grid grid-cols-3 gap-6 text-center">
              <div><div className="text-[10px] uppercase tracking-wider text-ink-400">Actual time</div><div className="mt-1 font-mono text-xl tabular-nums" data-testid="actual-time"><Elapsed start={mission.started_at} end={mission.ended_at} running={running} /></div></div>
              <div><div className="text-[10px] uppercase tracking-wider text-ink-400">Stages</div><div className="mt-1 font-mono text-xl tabular-nums">{completed}<span className="text-ink-500">/{STAGES.length}</span></div></div>
              <div><div className="text-[10px] uppercase tracking-wider text-ink-400">Speed</div><div className="mt-1 font-mono text-xl tabular-nums">{mission.speed}×</div></div>
            </div>
            <div className="flex flex-wrap items-center gap-1.5">
              <Button variant="secondary" size="sm" onClick={() => downloadReport(mission.id, 'html')} data-testid="download-mission-html">
                <Download />Download HTML
              </Button>
              <Button variant="outline" size="sm" onClick={() => downloadReport(mission.id, 'md')}>MD</Button>
              <Button variant="outline" size="sm" onClick={() => downloadReport(mission.id, 'json')}>JSON</Button>
              <Button variant="ghost" size="sm" onClick={() => openReportTab(mission.id)} title="Open printable report in new tab">
                <ExternalLink />
              </Button>
            </div>
          </div>
        </Card>
        {live ? <LiveTimers mission={mission} state={state} running={running} /> : <Card className="flex items-center gap-4 px-5 py-3">
          <RecoveryClock simMinute={simMinute} blocked={recoveryBlocked} started={simMinute > 0} size={132} />
          <div className="w-44 space-y-1.5 text-xs">
            <div className="text-[10px] uppercase tracking-wider text-ink-400">15-min recovery objective</div>
            <div className="text-ink-200">{clock?.phase ? titleCase(clock.phase) : recoveryBlocked ? 'Recovery blocked' : simMinute >= 15 ? 'Objective met' : 'Not started'}</div>
            <div className="text-ink-400">Simulated time runs separately from actual execution time.</div>
          </div>
        </Card>}
      </div>

      <PendingApprovals missionId={mission.id} />
      {mission.error && <div className="rounded-lg border border-crit/40 bg-crit/10 px-4 py-2 text-sm text-crit">Mission error: {mission.error}</div>}

      <div className="grid gap-4 2xl:grid-cols-[minmax(0,1fr)_400px] xl:grid-cols-[minmax(0,1fr)_360px]">
        <div className="min-w-0 space-y-4">
          <Card>
            <CardHeader title="Live agentic workflow" subtitle="One LangGraph StateGraph · shared state · SQLite checkpoints · click a stage to inspect" icon={<Workflow />}
              actions={<div className="hidden items-center gap-3 text-[11px] text-ink-400 md:flex">
                <span className="flex items-center gap-1"><CircleDot className="size-3 text-accent" />running</span>
                <span className="flex items-center gap-1"><CircleDot className="size-3 text-warn" />approval</span>
                <span className="flex items-center gap-1"><CircleDot className="size-3 text-ok" />done</span>
                <span className="flex items-center gap-1"><CircleDot className="size-3 text-crit" />blocked</span>
              </div>} />
            <WorkflowGraph statuses={statuses} selected={focus} onSelect={(id) => setSelected(id === selected ? null : id)} />
          </Card>

          <Card>
            <CardHeader title={stageMeta ? `${stageMeta.label}` : 'Stage inspector'} subtitle={stageMeta ? `${stageMeta.agent}${selected ? ' · pinned' : ' · following live stage'}` : 'Select a stage'}
              icon={<FileCode2 />} actions={<>
                {focus && <StatusBadge value={statuses[focus] ?? 'pending'} />}
                {selected && <Button size="sm" variant="ghost" onClick={() => setSelected(null)}>Follow live</Button>}
              </>} />
            <CardBody className="grid gap-4 lg:grid-cols-2">
              <div className="space-y-3">
                <InsightBlock insight={stageState?.insight ?? (focus === 'orchestrator' ? state.plan?.insight : undefined)} />
                <StageSummary stage={focus} state={state} />
                {!stageState && <p className="text-xs text-ink-400">Structured output appears here when the stage completes.</p>}
              </div>
              <div>
                <div className="mb-2 text-[11px] uppercase tracking-wider text-ink-400">Tool executions ({stageTools.length})</div>
                <ToolList tools={stageTools} />
              </div>
            </CardBody>
          </Card>

          <div className="grid gap-4 lg:grid-cols-[minmax(0,1fr)_300px]">
            <Card>
              <CardHeader title={live ? 'Live host graph' : 'Live enterprise graph'} subtitle="Nodes change colour as agents detect, contain and recover them · hover to trace connections" icon={<Share2 />} />
              <EnterpriseGraph className="h-[380px]" compact onSelect={setAsset} />
              <div className="border-t border-ink-700/70 px-4 py-2"><GraphLegend /></div>
            </Card>
            <Card>
              <CardHeader title="Business service health" icon={<Gauge />} />
              <CardBody><ServiceHealth /></CardBody>
            </Card>
          </div>
        </div>

        <Card className="flex max-h-[calc(100vh-150px)] flex-col xl:sticky xl:top-0">
          <CardHeader title="Agent activity stream" subtitle="Real events via WebSocket" icon={<Activity />} />
          <div className="flex flex-wrap gap-1 border-b border-ink-700/70 px-3 py-2">
            {['all', 'decision', 'tool', 'evidence', 'llm', 'approval'].map((f) => (
              <button key={f} onClick={() => setFilter(f)} className={cn('cursor-pointer rounded-md px-2 py-1 text-[11px] capitalize', filter === f ? 'bg-ink-700 text-ink-100' : 'text-ink-400 hover:text-ink-200')}>{f}</button>
            ))}
          </div>
          <div className="flex-1 overflow-y-auto p-3"><LiveFeed events={audit} filter={filter} /></div>
        </Card>
      </div>
      <AssetDrawer assetId={asset} onClose={() => setAsset(null)} />
    </div>
  )
}

function LiveTimers({ mission, state, running }: { mission: any; state: any; running: boolean }) {
  const m = state.improvement?.metrics ?? {}
  const th = state.threats ?? {}
  const [now, setNow] = React.useState(Date.now())
  React.useEffect(() => {
    if (!running) return
    const t = window.setInterval(() => setNow(Date.now()), 500)
    return () => window.clearInterval(t)
  }, [running])
  const det = th.detected_at ? th.detected_at * 1000 : null
  const containAt = state.containment?.verified_at ? state.containment.verified_at * 1000 : null
  const recoverAt = state.assurance?.passed_at ? state.assurance.passed_at * 1000 : null
  const cell = (label: string, v: number | null | undefined, live: boolean, help: string) => (
    <div title={help}>
      <div className="text-[10px] uppercase tracking-wider text-ink-400">{label}</div>
      <div className={cn('mt-1 font-mono text-xl tabular-nums', v == null ? 'text-ink-500' : live ? 'text-warn' : 'text-ok')}>{v == null ? '—' : fmtSecs(v)}</div>
    </div>
  )
  const mttd = m.time_to_detect_s ?? th.mttd_s
  const ttc = containAt && det ? (containAt - det) / 1000 : det && running && !state.containment ? (now - det) / 1000 : null
  const ttr = recoverAt && det ? (recoverAt - det) / 1000 : det && running && !state.assurance ? (now - det) / 1000 : null
  return (
    <Card className="grid grid-cols-3 items-center gap-6 px-5 py-3 text-center">
      {cell('Time to detect', mttd, false, 'First malicious behaviour (process start / first failed login) → first detection by the monitor')}
      {cell('Time to contain', ttc, !containAt, 'Detection → containment verified (includes human approval wait)')}
      {cell('Time to recover', ttr, !recoverAt, 'Detection → independent assurance PASS')}
      <div className="col-span-3 -mt-1 text-[10.5px] text-ink-500">Measured in real time on this machine{mission.status === 'awaiting_approval' ? ' · waiting for your approval' : ''}</div>
    </Card>
  )
}

function StageSummary({ stage, state }: { stage: string | null; state: any }) {
  if (!stage) return null
  const d = state[STATE_KEY[stage]]
  if (!d) return null
  if (state.plan?.sandbox_mode === 'live-host') {
    const live = LiveSummary({ stage, d, state })
    if (live) return live
  }
  switch (stage) {
    case 'asset_discovery':
      return (
        <div className="space-y-2">
          {d.discovered.map((x: any) => (
            <div key={x.asset_id} className="rounded-md border border-violet/30 bg-violet/5 p-2 text-xs">
              <div className="flex items-center gap-2"><Boxes className="size-3.5 text-violet" /><span className="font-semibold text-ink-100">{x.classification}</span><span className="font-mono text-ink-400">{x.ip}</span><span className="ml-auto">{Math.round(x.confidence * 100)}%</span></div>
              <div className="mt-1 text-ink-400">{x.sources.join(' · ')}</div>
            </div>
          ))}
          <div className="text-xs text-ink-400">Telemetry parse coverage {d.coverage.telemetry_parse_coverage}% · OT identity coverage {d.coverage.ot_identity_coverage}%</div>
        </div>
      )
    case 'policy_check':
      return (
        <div className="space-y-1.5">
          {d.actions.map((a: any, i: number) => (
            <div key={i} className="flex items-center gap-2 rounded-md border border-ink-750 bg-ink-900/50 px-2 py-1.5 text-xs">
              <span className="font-mono text-ink-100">{a.type}</span><span className="text-ink-400">{a.asset_id}</span>
              <span className="ml-auto"><StatusBadge value={{ allow: 'approved', require_approval: 'pending', recommend_only: 'mitigated', deny: 'rejected' }[a.decision as string] ?? a.decision} dot={false} /></span>
            </div>
          ))}
        </div>
      )
    case 'assurance':
      return (
        <div className="space-y-1">
          {d.checks.map((c: any) => <div key={c.check} className="flex items-center justify-between text-xs"><span className="text-ink-200">{c.check}</span><VerdictBadge value={c.verdict} /></div>)}
        </div>
      )
    case 'patching':
      return (
        <div className="space-y-1.5">
          {d.results.map((r: any) => (
            <div key={r.vuln_id} className="flex items-center gap-2 text-xs"><span className="font-mono">{r.patch_id}</span><StatusBadge value={r.status === 'verified' ? 'closed' : 'mitigated'} dot={false} /><ExecBadge value={r.execution ?? 'sandbox'} /><span className="text-ink-400">{r.from_version} → {r.to_version ?? r.verification?.version}</span></div>
          ))}
        </div>
      )
    default:
      return <details><summary className="cursor-pointer text-xs text-ink-400">Structured output</summary><JsonView data={d} maxHeight="max-h-64" /></details>
  }
}


function LiveSummary({ stage, d }: { stage: string; d: any; state?: any }): React.ReactElement | null {
  const row = (k: React.ReactNode, v: React.ReactNode, key?: any) => (
    <div key={key} className="flex items-center gap-2 rounded-md border border-ink-750 bg-ink-900/50 px-2 py-1.5 text-xs">{k}<span className="ml-auto">{v}</span></div>
  )
  switch (stage) {
    case 'orchestrator':
      return <div className="space-y-1 text-xs text-ink-300"><div>Host <span className="font-mono text-ink-100">{d.host?.hostname}</span> · {d.host?.os}</div><div>Running as {d.host?.admin ? 'administrator' : `standard user ${d.host?.user}`} · {d.safety?.policies} policies · fingerprint <span className="font-mono">{d.safety?.fingerprint}</span></div></div>
    case 'asset_discovery': {
      const c = d.coverage ?? {}
      return (
        <div className="space-y-2">
          <div className="grid grid-cols-3 gap-2 text-center">
            {[['Listeners', c.listeners], ['Public', c.public_listeners], ['Remote', c.remote_endpoints], ['LAN', c.lan_devices], ['Autoruns', c.autoruns], ['Findings', c.posture_findings]].map(([k, v]) => (
              <div key={k as string} className="rounded-lg border border-ink-750 py-1.5"><div className="font-mono text-base">{v ?? '—'}</div><div className="text-[10px] uppercase text-ink-400">{k}</div></div>
            ))}
          </div>
          {d.discovered.slice(0, 6).map((x: any) => row(<><Boxes className="size-3.5 text-violet" /><span className="text-ink-100">{x.classification}</span><span className="font-mono text-ink-400">{x.ip}</span></>, <span className="text-[10px] text-violet">new</span>, x.asset_id))}
        </div>
      )
    }
    case 'threat_detection':
      return (
        <div className="space-y-1.5">
          {d.findings.length === 0 && <p className="text-xs text-ok">No active threat behaviour found.</p>}
          {d.findings.map((f: any) => row(<><span className="font-mono text-[10px] text-ink-400">{f.rule}</span><span className="truncate text-ink-100">{f.title}</span></>, <StatusBadge value={f.severity === 'critical' ? 'compromised' : 'suspicious'} dot={false} />, f.key))}
          {d.incident && d.findings.length > 0 && <div className="text-xs text-ink-400">Correlated confidence {Math.round(d.incident.confidence * 100)}% from {d.incident.independent_sources} independent sources · time to detect {d.mttd_s ?? '—'} s</div>}
        </div>
      )
    case 'dependency_analysis':
      return (
        <div className="space-y-1.5 text-xs">
          {(d.attack_paths ?? []).slice(0, 3).map((p: any) => (
            <div key={p.id} className="rounded-md border border-accent/30 bg-accent/10 p-2">
              <div className="flex items-center justify-between"><span className="font-mono font-semibold text-ink-100">{p.id}</span><span className="font-mono text-accent">Risk {p.risk_score}/100</span></div>
              <div className="mt-0.5 text-ink-200">{p.node_names.join(' → ')}</div>
            </div>
          ))}
          {(d.process_trees ?? []).map((t: any) => (
            <div key={t.pid} className="rounded-md border border-crit/30 bg-crit/5 p-2">
              <div className="font-mono text-ink-100">PID {t.pid} · {t.name}</div>
              <div className="mt-0.5 text-ink-400">parent {t.parent?.name ?? '—'} · listening {(t.listening ?? []).join(', ') || '—'} · {(t.connections ?? []).slice(0, 2).join(' · ')}</div>
            </div>
          ))}
          <div className="text-ink-400">Blast radius {d.impact?.blast_radius} assets · services: {(d.impact?.services ?? []).map((s: any) => s.name).join(', ') || 'none'}</div>
        </div>
      )
    case 'agent_factory':
      return (
        <div className="space-y-1.5 text-xs text-ink-300">
          {d.name ? (
            <>
              <div>Synthesized <span className="font-mono text-violet">{d.name} v{d.version}</span></div>
              <div>Sandbox tests: <span className="font-mono text-ok">{d.fixtures ?? "Unknown"} fixtures</span> · replayed {d.parsed}/{d.replayed} frames</div>
              <div>Telemetry parse coverage: <span className="font-mono text-ok">{d.coverage_before}% → {d.coverage_after}%</span></div>
            </>
          ) : (
            <div>No open capability gaps · parse coverage {d.telemetry_parse_coverage == null ? 'Unavailable' : d.telemetry_parse_coverage+'%'}</div>
          )}
        </div>
      )
    case 'policy_check':
      return (
        <div className="space-y-1.5">
          {d.actions.map((a: any, i: number) => row(<><span className="font-mono text-ink-100">{a.type}</span><span className="truncate text-ink-400" title={a.target}>{a.target}</span></>,
            <StatusBadge value={({ allow: 'approved', require_approval: 'pending', recommend_only: 'mitigated', deny: 'rejected' } as any)[a.decision] ?? a.decision} dot={false} />, i))}
        </div>
      )
    case 'containment':
      return (
        <div className="space-y-1.5">
          {d.results.map((r: any, i: number) => row(<span className="truncate text-ink-100" title={r.action}>{r.action}</span>, <StatusBadge value={r.status === 'verified' ? 'closed' : r.status === 'failed' ? 'failed' : 'rejected'} dot={false} />, i))}
          {d.recommendations.map((r: any, i: number) => <div key={`r${i}`} className="rounded-md border border-warn/30 bg-warn/5 p-2 text-xs"><div className="text-ink-100">{r.action}</div><div className="mt-0.5 font-mono text-[10.5px] text-ink-300">{r.recommendation}</div></div>)}
          <div className={cn('text-xs', d.verified ? 'text-ok' : 'text-crit')}>{d.verified ? 'Containment verified by re-scan' : 'Containment NOT verified'}</div>
        </div>
      )
    case 'recovery':
      return <div className="space-y-1 text-xs text-ink-300">{d.skipped ? 'Web root intact: nothing to restore.' : <>Baseline {d.baseline?.ok ? 'verified' : 'FAILED'} · restored {(d.restored ?? []).join(', ') || '—'} · quarantined {(d.quarantined ?? []).length}</>}</div>
    case 'restart':
      return (
        <div className="space-y-1.5">
          {Object.entries(d.gate ?? {}).map(([k, v]) => row(<span className="text-ink-200">{titleCase(k)}</span>, <VerdictBadge value={v ? 'PASS' : 'FAIL'} />, k))}
        </div>
      )
    case 'improvement':
      return (
        <div className="space-y-1.5 text-xs text-ink-300">
          {d.detector_version && <div>Detector evolved to <span className="font-mono text-violet">learned-ioc-detector v{d.detector_version}</span> · {d.watchlist_size} indicators</div>}
          {d.metrics && <div className="font-mono text-ink-400">detect {d.metrics.time_to_detect_s ?? '—'}s · contain {d.metrics.time_to_contain_s ?? '—'}s · recover {d.metrics.time_to_recover_s ?? '—'}s</div>}
          {(d.lessons ?? []).map((l: string, i: number) => <div key={i}>• {l}</div>)}
        </div>
      )
    default:
      return null
  }
}
