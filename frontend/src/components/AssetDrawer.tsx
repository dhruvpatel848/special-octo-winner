import { Sheet } from '@/components/ui/sheet'
import { KV, Skeleton } from '@/components/ui/misc'
import { Tabs, TabsContent, TabsList, TabsTrigger } from '@/components/ui/tabs'
import { CategoryIcon, CritBadge, DataTable, ExecBadge, JsonView, ProgressBar, SeverityBadge, StatusBadge } from '@/components/domain'
import { useApi } from '@/lib/api'
import { fmtDateTime, titleCase } from '@/lib/utils'

export function AssetDrawer({ assetId, onClose }: { assetId: string | null; onClose: () => void }) {
  const { data: a, loading } = useApi(assetId ? `/api/assets/${assetId}` : null, ['asset', 'evidence'])
  return (
    <Sheet open={!!assetId} onOpenChange={(o) => !o && onClose()} width="max-w-2xl"
      title={a ? <span className="flex items-center gap-2"><CategoryIcon category={a.category} className="text-accent" />{a.hostname}<span className="font-mono text-xs text-ink-400">{a.id}</span></span> : 'Asset'}
      subtitle={a ? `${a.asset_type} · ${a.environment.toUpperCase()} · zone ${a.zone}` : undefined}>
      {loading || !a ? (
        <div className="space-y-3"><Skeleton className="h-6 w-1/2" /><Skeleton className="h-40" /><Skeleton className="h-24" /></div>
      ) : (
        <div className="space-y-4">
          <div className="flex flex-wrap items-center gap-2">
            <StatusBadge value={a.status} />
            <CritBadge value={a.criticality} />
            {!a.managed && <span className="rounded-md border border-violet/30 bg-violet/10 px-1.5 py-0.5 text-[11px] text-violet">Unmanaged</span>}
            {a.sandbox_service && <span className="rounded-md border border-ok/30 bg-ok/10 px-1.5 py-0.5 text-[11px] text-ok">Sandbox-backed: {a.sandbox_service}</span>}
          </div>
          <Tabs defaultValue="overview">
            <TabsList>
              <TabsTrigger value="overview">Overview</TabsTrigger>
              <TabsTrigger value="deps">Dependencies ({a.dependencies.length})</TabsTrigger>
              <TabsTrigger value="vulns">Vulns ({a.vulnerabilities.length})</TabsTrigger>
              <TabsTrigger value="alerts">Alerts ({a.alerts.length})</TabsTrigger>
              <TabsTrigger value="telemetry">Telemetry</TabsTrigger>
              <TabsTrigger value="evidence">Evidence ({a.evidence.length})</TabsTrigger>
            </TabsList>
            <TabsContent value="overview">
              <div className="grid gap-4 md:grid-cols-2">
                <div>
                  <KV k="IP address" v={a.ip} mono />
                  <KV k="MAC" v={a.mac} mono />
                  <KV k="Operating system" v={a.os} />
                  <KV k="Vendor / model" v={[a.vendor, a.model].filter(Boolean).join(' · ') || '—'} />
                  <KV k="Firmware" v={a.firmware} />
                  <KV k="Owner" v={a.owner ?? <span className="text-warn">Ownership gap</span>} />
                </div>
                <div>
                  <KV k="First seen" v={fmtDateTime(a.first_seen)} />
                  <KV k="Last seen" v={fmtDateTime(a.last_seen)} />
                  <KV k="Discovery sources" v={(a.discovery_sources ?? []).join(', ') || '—'} />
                  <div className="py-2">
                    <div className="mb-1 flex justify-between text-[13px]"><span className="text-ink-400">Classification confidence</span><span className="tabular-nums">{Math.round(a.classification_confidence * 100)}%</span></div>
                    <ProgressBar value={a.classification_confidence * 100} tone={a.classification_confidence > 0.85 ? 'bg-ok' : 'bg-warn'} />
                  </div>
                  <div className="pt-1 text-[13px] text-ink-400">Software</div>
                  <div className="mt-1 flex flex-wrap gap-1">
                    {Object.entries(a.software ?? {}).map(([k, v]) => <span key={k} className="rounded border border-ink-600 px-1.5 py-0.5 font-mono text-[11px]">{k} {String(v)}</span>)}
                  </div>
                </div>
              </div>
            </TabsContent>
            <TabsContent value="deps">
              <DataTable rows={a.dependencies} rowKey={(d: any) => d.id} dense columns={[
                { key: 'source', header: 'Source', render: (d: any) => <span className={d.source === a.id ? 'text-accent' : ''}>{d.source}</span> },
                { key: 'relation', header: 'Relation', render: (d: any) => titleCase(d.relation) },
                { key: 'target', header: 'Target', render: (d: any) => <span className={d.target === a.id ? 'text-accent' : ''}>{d.target}</span> },
                { key: 'criticality', header: 'Criticality', render: (d: any) => <CritBadge value={d.criticality} /> },
                { key: 'discovered', header: 'Origin', render: (d: any) => d.discovered ? <span className="text-violet">discovered</span> : 'CMDB' },
              ]} />
            </TabsContent>
            <TabsContent value="vulns">
              <DataTable rows={a.vulnerabilities} rowKey={(v: any) => v.id} dense columns={[
                { key: 'cve', header: 'CVE', render: (v: any) => <span className="font-mono text-xs">{v.cve}</span> },
                { key: 'title', header: 'Title' },
                { key: 'cvss', header: 'CVSS' },
                { key: 'status', header: 'Status', render: (v: any) => <StatusBadge value={v.status} /> },
              ]} />
            </TabsContent>
            <TabsContent value="alerts">
              <DataTable rows={a.alerts} rowKey={(x: any) => x.id} dense columns={[
                { key: 'title', header: 'Alert' },
                { key: 'severity', header: 'Severity', render: (x: any) => <SeverityBadge value={x.severity} /> },
                { key: 'status', header: 'Status', render: (x: any) => <StatusBadge value={x.status} /> },
              ]} />
            </TabsContent>
            <TabsContent value="telemetry">
              <div className="space-y-1.5">
                {a.telemetry.map((t: any) => (
                  <div key={t.id} className="flex items-start gap-2 rounded-md border border-ink-750 bg-ink-900/50 px-2.5 py-1.5 text-xs">
                    <span className="w-24 shrink-0 font-mono text-ink-400">{t.source}</span>
                    <span className="w-32 shrink-0 text-ink-200">{t.event_type}</span>
                    <span className="min-w-0 truncate font-mono text-ink-400">{JSON.stringify(t.payload)}</span>
                  </div>
                ))}
                {!a.telemetry.length && <p className="text-sm text-ink-400">No telemetry attributed to this asset.</p>}
              </div>
            </TabsContent>
            <TabsContent value="evidence">
              <div className="space-y-2">
                {a.evidence.map((e: any) => (
                  <div key={e.id} className="rounded-md border border-ink-750 bg-ink-900/50 p-2.5">
                    <div className="flex items-center gap-2 text-xs"><ExecBadge value={e.execution} /><span className="text-ink-400">{e.stage}</span><span className="ml-auto font-mono text-ink-500">{e.id}</span></div>
                    <p className="mt-1 text-[13px] text-ink-100">{e.title}</p>
                  </div>
                ))}
                {!a.evidence.length && <p className="text-sm text-ink-400">No evidence recorded yet.</p>}
              </div>
            </TabsContent>
          </Tabs>
          <details className="text-xs text-ink-400"><summary className="cursor-pointer">Raw record</summary><JsonView data={{ ...a, telemetry: undefined, evidence: undefined }} /></details>
        </div>
      )}
    </Sheet>
  )
}
