import { usePermissions } from '@/lib/session'
import { Bot, Cpu, FlaskConical, GitBranch, Loader2, ShieldCheck, ShieldX, Sparkles, TrendingUp } from 'lucide-react'
import * as React from 'react'
import { Bar, BarChart, ResponsiveContainer, Tooltip, XAxis, YAxis } from 'recharts'
import { CodeBlock, DataTable, JsonView, StatusBadge } from '@/components/domain'
import { InsightBlock } from '@/components/mission/Widgets'
import { Badge } from '@/components/ui/badge'
import { Button } from '@/components/ui/button'
import { Card, CardBody, CardHeader } from '@/components/ui/card'
import { Empty, KV, PageHeader, Stat } from '@/components/ui/misc'
import { Tabs, TabsContent, TabsList, TabsTrigger } from '@/components/ui/tabs'
import { api, useApi } from '@/lib/api'
import { useLive } from '@/lib/live'
import { useMission } from '@/lib/mission'
import { cn, fmtDateTime } from '@/lib/utils'

const TT = { contentStyle: { background: '#171717', border: '1px solid #333333', borderRadius: 8, fontSize: 12 }, itemStyle: { color: '#eef2fb' }, cursor: { fill: 'rgba(139,92,246,0.08)' } }

export default function Agents() {
  const {production}=usePermissions()
  const { data: agents, reload } = useApi<any[]>('/api/agents', ['registry', 'reset', 'factory'], 300)
  const { data: adaptive, reload: reloadAdaptive } = useApi<any>('/api/adaptive', ['registry', 'settings', 'reset', 'mission'], 400)
  const { mission } = useMission()
  const factoryLive = useLive((s) => s.factory)
  const generated = (agents ?? []).filter((a) => a.kind === 'generated')
  const core = (agents ?? []).filter((a) => a.kind === 'core')
  const [selId, setSelId] = React.useState<number | null>(null)
  const [synthBusy, setSynthBusy] = React.useState<string | null>(null)
  const selected = generated.find((g) => g.id === selId) ?? generated[0]
  const liveCode = [...factoryLive].reverse().find((f) => f.phase === 'code')
  const f = mission?.state?.factory
  const generating = mission?.stage === 'agent_factory' && mission.status === 'running'

  const runSynthesize = async (gap?: string) => {
    setSynthBusy(gap ?? 'auto')
    try {
      const res: any = await api('/api/agents/synthesize', { method: 'POST', json: { target_gap: gap ?? null } })
      reload()
      reloadAdaptive()
      if (res?.registry_id) setSelId(res.registry_id)
    } finally {
      setSynthBusy(null)
    }
  }

  return (
    <div className="space-y-4">
      <PageHeader
        title="Agent capabilities"
        subtitle="Registered capabilities and observed telemetry coverage"
        icon={<Bot />}
        actions={
          <>
            <Badge tone="accent">{core.length} core</Badge>
            <Badge tone="violet">{generated.length} generated versions</Badge>
            {!production && <><Button size="sm" disabled={!!synthBusy} onClick={() => runSynthesize('gcp_vpc_flow')}>
              {synthBusy === 'gcp_vpc_flow' ? <Loader2 className="animate-spin" /> : <Sparkles />}
              Synthesize GCP Flow Guard
            </Button>
            <Button size="sm" variant="outline" disabled={!!synthBusy} onClick={() => runSynthesize('cloud_shadow_sprawl')}>
              {synthBusy === 'cloud_shadow_sprawl' ? <Loader2 className="animate-spin" /> : <Sparkles />}
              Synthesize Shadow CI Auditor
            </Button></>}
          </>
        }
      />

      {adaptive && (
        <div className="grid grid-cols-2 gap-3 lg:grid-cols-4">
          <Stat label="Self-Adaptive Posture" value={adaptive.posture_mode.replace('_', ' ')} tone="text-violet" icon={<Bot />}
            sub={`Scan every ${adaptive.scan_cadence_s}s · ${adaptive.missions_completed} missions learned`} />
          <Stat label="Dynamic Confidence Gate" value={adaptive.adaptive_confidence_threshold} tone="text-accent" icon={<ShieldCheck />}
            sub="Auto-calibrated from threat pressure & IOC memory" />
          <Stat label="Telemetry Parse Coverage" value={`${adaptive.telemetry_parse_coverage}%`} tone={adaptive.unparsed_events ? 'text-warn' : 'text-ok'} icon={<TrendingUp />}
            sub={adaptive.unparsed_events ? `${adaptive.unparsed_events} unparsed frames pending replay` : 'All cloud & host telemetry parsed'} />
          <Stat label="Capability Gaps" value={adaptive.capability_gaps.length} tone={adaptive.capability_gaps.length ? 'text-warn' : 'text-ok'} icon={<Sparkles />}
            sub={adaptive.capability_gaps[0]?.recommended_agent ?? 'Zero unaddressed specialist gaps'} />
        </div>
      )}

      {generating && liveCode && (
        <Card className="border-accent/40">
          <CardHeader title={`Generating ${liveCode.version} · attempt ${liveCode.attempt}`} subtitle={liveCode.generator} icon={<Sparkles />} />
          <CardBody><CodeBlock code={liveCode.code} maxHeight="max-h-72" /></CardBody>
        </Card>
      )}

      <div className={production&&!selected?"grid":"grid gap-4 xl:grid-cols-[340px_minmax(0,1fr)]"}>
        <div className="space-y-4">
          {(!production || selected) && <Card>
            <CardHeader title="Generated specialist versions" icon={<GitBranch />} />
            <CardBody className="space-y-1.5">
              {generated.map((g) => (
                <button key={g.id} onClick={() => setSelId(g.id)} data-testid={`agent-version-${g.version}`}
                  className={cn('w-full cursor-pointer rounded-lg border px-3 py-2 text-left', selected?.id === g.id ? 'border-accent/50 bg-accent/5' : 'border-ink-750 hover:border-ink-600')}>
                  <div className="flex items-center justify-between gap-2"><span className="font-mono text-[12px] text-ink-100">{g.name}</span><StatusBadge value={g.status} /></div>
                  <div className="mt-0.5 flex justify-between text-[11px] text-ink-400"><span>v{g.version} · {g.generated_by}</span><span>{fmtDateTime(g.created_at)}</span></div>
                </button>
              ))}
              {!generated.length && <Empty title="No generated agents yet" hint="After a mission, the platform turns confirmed indicators into a new detector version." icon={<Sparkles />} />}
            </CardBody>
          </Card>}
          <Card>
            <CardHeader title="Core capabilities" icon={<Cpu />} />
            <DataTable rows={core} rowKey={(a: any) => a.id} dense columns={[
              { key: 'description', header: 'Agent', render: (a: any) => <div><div className="text-[12px] text-ink-100">{a.description}</div><div className="font-mono text-[10px] text-ink-500">{a.name}@{a.version}</div></div> },
              { key: 'status', header: '', render: (a: any) => <StatusBadge value={a.status} /> },
            ]} />
          </Card>
        </div>

        {selected ? <AgentDetail agent={selected} factory={f && f.registry_id === selected.id ? f : null} /> : !production && (
          <Card><CardBody><Empty title="Select a generated agent" /></CardBody></Card>
        )}
      </div>
    </div>
  )
}

function AgentDetail({ agent, factory }: { agent: any; factory: any }) {
  const last = agent.tests?.last ?? {}
  const tests: any[] = last.tests ?? []
  const attempts: any[] = agent.tests?.attempts ?? []
  const m = agent.metrics ?? {}
  const covData = m.coverage_before ? [
    { name: 'Telemetry parse %', before: m.coverage_before.telemetry_parse_coverage, after: m.coverage_after.telemetry_parse_coverage },
    { name: 'OT identity %', before: m.coverage_before.ot_identity_coverage, after: m.coverage_after.ot_identity_coverage },
  ] : []
  const failedIssues: string[] = agent.validation?.issues ?? []
  return (
    <Card>
      <CardHeader title={<span className="flex items-center gap-2">{agent.name}<span className="font-mono text-xs text-ink-400">v{agent.version}</span></span>} subtitle={agent.description}
        icon={<Bot />} actions={<StatusBadge value={agent.status} />} />
      <CardBody>
        <Tabs defaultValue="code">
          <TabsList>
            <TabsTrigger value="code">Generated code</TabsTrigger>
            <TabsTrigger value="tests">Tests ({tests.filter((t) => t.passed).length}/{tests.length})</TabsTrigger>
            <TabsTrigger value="spec">Specification</TabsTrigger>
            <TabsTrigger value="validation">Validation & sandbox</TabsTrigger>
            <TabsTrigger value="impact">Improvement</TabsTrigger>
          </TabsList>
          <TabsContent value="code">
            <div className="mb-2 flex flex-wrap items-center gap-2 text-xs text-ink-400">
              <span>SHA-256 <span className="font-mono text-ink-300">{agent.code_sha256?.slice(0, 24)}…</span></span>
              <span>· generator: {agent.generated_by}</span>
              {agent.permissions?.map((p: string) => <Badge key={p} tone={p.startsWith('network') || p.includes('policy') ? 'crit' : 'neutral'}>{p}</Badge>)}
            </div>
            {agent.code ? <CodeBlock code={agent.code} highlightLines={failedIssues.map((i) => Number(/line (\d+)/.exec(i)?.[1])).filter(Boolean)} /> : <Empty title="No code" />}
          </TabsContent>
          <TabsContent value="tests">
            <div className="mb-3 grid grid-cols-3 gap-2">
              {['positive', 'negative', 'unseen'].map((c) => {
                const t = tests.filter((x) => x.category === c)
                const ok = t.filter((x) => x.passed).length
                return <div key={c} className={cn('rounded-lg border p-3', ok === t.length && t.length ? 'border-ok/30 bg-ok/5' : 'border-crit/30 bg-crit/5')}>
                  <div className="text-[11px] uppercase tracking-wider text-ink-400">{c} fixtures</div><div className="mt-1 font-mono text-xl">{ok}/{t.length}</div></div>
              })}
            </div>
            <div className="space-y-1.5">
              {tests.map((t) => (
                <details key={t.id} className="rounded-md border border-ink-750 bg-ink-900/50">
                  <summary className="flex cursor-pointer list-none items-center gap-2 px-3 py-1.5 text-xs">
                    <span className={cn('size-1.5 rounded-full', t.passed ? 'bg-ok' : 'bg-crit')} /><span className="font-mono">{t.id}</span><Badge>{t.category}</Badge>
                    <span className="ml-auto">{t.passed ? <span className="text-ok">pass</span> : <span className="text-crit">fail</span>}</span>
                  </summary>
                  <div className="grid gap-2 p-2 md:grid-cols-2">
                    <div><div className="mb-1 text-[10px] uppercase text-ink-500">Expected</div><JsonView data={t.expected} maxHeight="max-h-40" /></div>
                    <div><div className="mb-1 text-[10px] uppercase text-ink-500">Actual</div><JsonView data={t.error ?? t.actual} maxHeight="max-h-40" /></div>
                  </div>
                </details>
              ))}
              {!tests.length && <p className="text-sm text-ink-400">Tests were not executed — the candidate was rejected by static validation first.</p>}
            </div>
          </TabsContent>
          <TabsContent value="spec"><JsonView data={agent.spec} maxHeight="max-h-[520px]" /></TabsContent>
          <TabsContent value="validation">
            <div className="grid gap-4 lg:grid-cols-2">
              <div className="space-y-2">
                <div className="text-[11px] uppercase tracking-wider text-ink-400">Generation attempts</div>
                {attempts.map((a) => (
                  <div key={a.attempt} className="rounded-lg border border-ink-750 bg-ink-900/50 p-3 text-xs">
                    <div className="flex items-center gap-2"><span className="font-semibold text-ink-100">Attempt {a.attempt}</span><span className="text-ink-400">{a.generator}</span>
                      <span className="ml-auto">{a.validation.passed ? <Badge tone="ok"><ShieldCheck />static ok</Badge> : <Badge tone="crit"><ShieldX />rejected</Badge>}</span>
                      {a.tests && (a.tests.ok ? <Badge tone="ok">tests ok</Badge> : <Badge tone="crit">tests failed</Badge>)}</div>
                    {a.validation.issues?.length > 0 && <ul className="mt-1.5 space-y-0.5 text-crit">{a.validation.issues.map((i: string) => <li key={i}>• {i}</li>)}</ul>}
                    {a.tests?.by_category && <div className="mt-1 text-ink-400">{Object.entries(a.tests.by_category).map(([k, v]: any) => `${k} ${v.passed}/${v.total}`).join(' · ')}</div>}
                  </div>
                ))}
              </div>
              <div>
                <div className="mb-2 flex items-center gap-1.5 text-[11px] uppercase tracking-wider text-ink-400"><FlaskConical className="size-3.5" />Isolated execution sandbox</div>
                <KV k="Interpreter flags" v="python -I -S (isolated, stdlib only)" mono />
                <KV k="Network egress" v={last.canary?.network_egress_blocked ? <span className="text-ok">blocked (verified by canary)</span> : '—'} />
                <KV k="Filesystem access" v={last.canary?.filesystem_blocked ? <span className="text-ok">blocked (verified by canary)</span> : '—'} />
                <KV k="Secrets in environment" v={last.limits?.secrets ?? '—'} />
                <KV k="Limits" v={last.limits ? `${last.limits.timeout_s}s · ${last.limits.memory_mb} MB` : '—'} />
                <KV k="Peak memory" v={last.peak_rss_mb != null ? `${last.peak_rss_mb} MB` : '—'} />
                <KV k="Duration" v={last.duration_ms != null ? `${last.duration_ms} ms` : '—'} />
                <KV k="Runtime violations" v={(last.violations ?? []).join(', ') || 'none'} />
                <KV k="Activation" v={agent.activated_at ? `approved ${fmtDateTime(agent.activated_at)}` : agent.status} />
              </div>
            </div>
          </TabsContent>
          <TabsContent value="impact">
            {covData.length ? (
              <div className="grid gap-4 lg:grid-cols-2">
                <div>
                  <div className="mb-2 flex items-center gap-1.5 text-[11px] uppercase tracking-wider text-ink-400"><TrendingUp className="size-3.5" />Discovery coverage before vs after replay</div>
                  <ResponsiveContainer width="100%" height={220}>
                    <BarChart data={covData}><XAxis dataKey="name" tick={{ fill: '#aaa6a6', fontSize: 11 }} axisLine={false} tickLine={false} /><YAxis domain={[0, 100]} tick={{ fill: '#aaa6a6', fontSize: 10 }} axisLine={false} tickLine={false} /><Tooltip {...TT} />
                      <Bar dataKey="before" fill="#8d5cfc" radius={[4, 4, 0, 0]} /><Bar dataKey="after" fill="#fe4a23" radius={[4, 4, 0, 0]} /></BarChart>
                  </ResponsiveContainer>
                </div>
                <div>
                  <KV k="Frames replayed" v={m.replayed} />
                  <KV k="Frames parsed" v={m.parsed} />
                  <KV k="Device identities recovered" v={m.identities} />
                  <KV k="New dependency edges" v={m.new_edges} />
                  <KV k="Telemetry coverage" v={`${m.coverage_before.telemetry_parse_coverage}% → ${m.coverage_after.telemetry_parse_coverage}%`} />
                  <KV k="OT identity coverage" v={`${m.coverage_before.ot_identity_coverage}% → ${m.coverage_after.ot_identity_coverage}%`} />
                </div>
              </div>
            ) : <Empty title="No replay metrics" hint="Metrics appear after the agent is approved, activated and replays unsupported telemetry." />}
            {factory?.insight && <div className="mt-4"><InsightBlock insight={factory.insight} /></div>}
          </TabsContent>
        </Tabs>
      </CardBody>
    </Card>
  )
}
