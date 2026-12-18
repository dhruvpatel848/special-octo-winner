import { ArrowRight, CheckCircle2, RefreshCw, Share2, ShieldAlert, Target, Zap } from 'lucide-react'
import * as React from 'react'
import { AssetDrawer } from '@/components/AssetDrawer'
import { EnterpriseGraph, GraphLegend } from '@/components/EnterpriseGraph'
import { DataTable, SeverityBadge, StatusBadge } from '@/components/domain'
import { Badge } from '@/components/ui/badge'
import { Button } from '@/components/ui/button'
import { Card, CardBody, CardHeader } from '@/components/ui/card'
import { PageHeader, Stat } from '@/components/ui/misc'
import { Tabs, TabsContent, TabsList, TabsTrigger } from '@/components/ui/tabs'
import { api, useApi } from '@/lib/api'
import { cn, fmtMoney } from '@/lib/utils'

export default function Graph() {
  const { data } = useApi('/api/graph', ['graph', 'reset', 'service'], 2500)
  const { data: ap, reload: reloadAp } = useApi<any>('/api/attack-paths', ['graph', 'reset'], 3000)
  const [svc, setSvc] = React.useState<string | null>(null)
  const [sel, setSel] = React.useState<string | null>(null)
  const [validating, setValidating] = React.useState(false)

  const runValidate = async () => {
    setValidating(true)
    try {
      await api('/api/attack-paths/validate', { method: 'POST' })
      reloadAp()
    } finally {
      setValidating(false)
    }
  }

  return (
    <div className="space-y-4">
      <PageHeader
        title="Cloud, Host & Attack CI Dependency Graph"
        subtitle="Unified dependency topology across Google Cloud, workspace host, and multi-hop Attack Path Intelligence"
        icon={<Share2 />}
        actions={
          <Button size="sm" variant="outline" disabled={validating} onClick={runValidate}>
            <RefreshCw className={cn('size-3.5', validating && 'animate-spin')} />
            {validating ? 'Probing CIs…' : 'Validate Attack CIs'}
          </Button>
        }
      />

      {ap && (
        <div className="grid grid-cols-2 gap-3 md:grid-cols-4">
          <Stat label="Attack paths mapped" value={ap.summary.paths_found} tone="text-crit" icon={<Zap />} sub={`${ap.critical_paths} critical kill-chains`} />
          <Stat label="Entry surfaces" value={ap.summary.entry_points} tone="text-warn" icon={<Target />} sub={`${ap.summary.crown_jewels} Crown Jewel CIs`} />
          <Stat label="Weak-link chokepoints" value={ap.summary.weak_links} tone="text-accent" icon={<Share2 />} sub={`Top: ${ap.summary.top_chokepoint ?? '—'}`} />
          <Stat label="Attack CI probes" value={`${ap.ci_validations.length - ap.summary.ci_exposed_count}/${ap.ci_validations.length} Hardened`}
            tone={ap.summary.ci_exposed_count ? 'text-high' : 'text-ok'} icon={<ShieldAlert />} sub={`${ap.summary.ci_exposed_count} CIs exposed`} />
        </div>
      )}

      <Tabs defaultValue="topology">
        <TabsList>
          <TabsTrigger value="topology">Unified Dependency Graph</TabsTrigger>
          <TabsTrigger value="attack_ci">Attack Path Intelligence & CI Validator ({ap?.paths?.length ?? 0})</TabsTrigger>
        </TabsList>

        <TabsContent value="topology">
          <div className="grid gap-4 xl:grid-cols-[minmax(0,1fr)_300px]">
            <Card>
              <div className="flex items-center justify-between border-b border-ink-700/70 px-4 py-2.5">
                <GraphLegend />
                {data && <span className="text-xs text-ink-400">{data.stats.nodes} nodes · {data.stats.edges} edges · {data.stats.components} components</span>}
              </div>
              <EnterpriseGraph className="h-[calc(100vh-260px)] min-h-[540px]" selectedService={svc} onSelect={setSel} />
            </Card>
            <Card>
              <CardHeader title="Business Services" subtitle="Highlight what a service depends on" />
              <CardBody className="space-y-2">
                <button onClick={() => setSvc(null)} className={cn('w-full cursor-pointer rounded-lg border px-3 py-2 text-left text-[13px]', !svc ? 'border-accent/50 bg-accent/10' : 'border-ink-750 hover:border-ink-600')}>All assets</button>
                {(data?.services ?? []).map((s: any) => (
                  <button key={s.id} onClick={() => setSvc(s.id === svc ? null : s.id)} data-testid={`svc-${s.id}`}
                    className={cn('w-full cursor-pointer rounded-lg border px-3 py-2 text-left', svc === s.id ? 'border-accent/50 bg-accent/10' : 'border-ink-750 hover:border-ink-600')}>
                    <div className="flex items-center justify-between gap-2"><span className="text-[13px] font-medium text-ink-100">{s.name}</span><StatusBadge value={s.status} dot={false} /></div>
                    <div className="mt-0.5 text-[11px] text-ink-400">{s.tier} · RTO {s.rto_minutes}m{s.revenue_per_hour ? ` · ${fmtMoney(s.revenue_per_hour)}/h` : ''} · {s.assets.length} assets</div>
                  </button>
                ))}
              </CardBody>
            </Card>
          </div>
        </TabsContent>

        <TabsContent value="attack_ci">
          <div className="space-y-4">
            <Card>
              <CardHeader title="Predicted Multi-Hop Attack Paths" subtitle="Shortest highest-probability traversal from external/exposed entry CIs to Crown Jewels" icon={<Zap />} />
              <CardBody className="space-y-3">
                {(ap?.paths ?? []).map((p: any) => (
                  <div key={p.id} className="rounded-xl border border-ink-750 bg-ink-900/60 p-3.5">
                    <div className="flex flex-wrap items-center justify-between gap-2">
                      <div className="flex items-center gap-2">
                        <SeverityBadge value={p.severity} />
                        <span className="font-mono text-xs font-bold text-ink-100">{p.id}</span>
                        <span className="text-xs text-ink-400">Likelihood {Math.round(p.likelihood * 100)}% · {p.hop_count} hop(s)</span>
                        {p.impacted_services?.map((s: string) => <Badge key={s} tone="violet">{s}</Badge>)}
                      </div>
                      <span className="font-mono text-sm font-bold text-accent">Risk {p.risk_score}/100</span>
                    </div>

                    <div className="mt-2.5 flex flex-wrap items-center gap-1.5 text-xs">
                      {p.hops.map((h: any, idx: number) => (
                        <React.Fragment key={idx}>
                          {idx === 0 && (
                            <button type="button" onClick={() => setSel(h.from)} className="cursor-pointer rounded-md border border-ink-600 bg-ink-850 px-2.5 py-1 font-mono text-ink-100 hover:border-accent">
                              {h.from_name}
                            </button>
                          )}
                          <span className="inline-flex items-center gap-1 rounded bg-crit/10 px-1.5 py-0.5 font-mono text-[10px] text-crit">
                            {h.technique} <ArrowRight className="size-3" />
                          </span>
                          <button type="button" onClick={() => setSel(h.to)} className="cursor-pointer rounded-md border border-accent/40 bg-accent/10 px-2.5 py-1 font-mono text-ink-100 hover:border-accent">
                            {h.to_name}
                          </button>
                        </React.Fragment>
                      ))}
                    </div>
                    <div className="mt-2 text-xs text-ink-300">
                      <span className="font-semibold text-ok">Recommended Chain-Breaker:</span> {p.recommended_break}
                    </div>
                  </div>
                ))}
              </CardBody>
            </Card>

            <div className="grid gap-4 lg:grid-cols-2">
              <Card>
                <CardHeader title="Weak-Link Chokepoint CIs" subtitle="Ranked by attack-path betweenness × CVSS × governance gap" />
                <DataTable
                  rows={ap?.weak_links ?? []}
                  rowKey={(w: any) => w.asset_id}
                  onRowClick={(w: any) => setSel(w.asset_id)}
                  dense
                  columns={[
                    { key: 'hostname', header: 'Chokepoint CI', render: (w: any) => <span className="font-mono text-xs text-ink-100">{w.hostname}</span> },
                    { key: 'paths_traversed', header: 'Paths', render: (w: any) => <span className="font-mono text-xs">{w.paths_traversed}</span> },
                    { key: 'leverage_score', header: 'Leverage', render: (w: any) => <span className="font-mono text-xs font-bold text-crit">{w.leverage_score}/100</span> },
                    { key: 'remediation', header: 'Remediation', render: (w: any) => <span className="text-xs text-ink-400">{w.remediation}</span> },
                  ]}
                />
              </Card>

              <Card>
                <CardHeader title="Live Attack CI Validation Verdicts" subtitle="Non-destructive readiness & exploitability checks" />
                <CardBody className="space-y-2.5">
                  {(ap?.ci_validations ?? []).map((v: any, idx: number) => (
                    <div key={idx} onClick={() => setSel(v.ci_id)} className="cursor-pointer rounded-lg border border-ink-750 bg-ink-900/60 p-3 text-xs hover:border-ink-600">
                      <div className="flex items-center justify-between gap-2">
                        <span className="font-semibold text-ink-100">{v.ci_name} · {v.check}</span>
                        {v.verdict === 'HARDENED'
                          ? <Badge tone="ok"><CheckCircle2 className="size-3" />HARDENED</Badge>
                          : <Badge tone="crit">{v.verdict}</Badge>}
                      </div>
                      <div className="mt-1 font-mono text-[11px] text-ink-400">{v.technique} · {v.detail}</div>
                    </div>
                  ))}
                </CardBody>
              </Card>
            </div>
          </div>
        </TabsContent>
      </Tabs>

      <AssetDrawer assetId={sel} onClose={() => setSel(null)} />
    </div>
  )
}
