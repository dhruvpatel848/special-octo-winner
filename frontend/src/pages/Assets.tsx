import { usePermissions } from '@/lib/session'
import { Boxes, Cloud, Radio, RefreshCw, Search, ShieldAlert, ShieldCheck } from 'lucide-react'
import * as React from 'react'
import { AssetDrawer } from '@/components/AssetDrawer'
import { CategoryIcon, CritBadge, DataTable, StatusBadge } from '@/components/domain'
import { Badge } from '@/components/ui/badge'
import { Button } from '@/components/ui/button'
import { Card, CardBody, CardHeader } from '@/components/ui/card'
import { Input, Select } from '@/components/ui/input'
import { ErrorState, PageHeader, Skeleton, Stat } from '@/components/ui/misc'
import { Tabs, TabsContent, TabsList, TabsTrigger } from '@/components/ui/tabs'
import { api, useApi, type Asset } from '@/lib/api'
import { fmtDateTime, cn } from '@/lib/utils'

// Classification tier colours
const TIER_TONE: Record<string, 'ok' | 'warn' | 'crit' | 'neutral' | 'accent' | 'violet'> = {
  known_managed:        'ok',
  known_unmanaged:      'warn',
  unknown_authorized:   'accent',
  unknown_unauthorized: 'crit',
}
const TIER_LABEL: Record<string, string> = {
  known_managed:        'Known · Managed',
  known_unmanaged:      'Known · Unmanaged',
  unknown_authorized:   'Unknown · Auth',
  unknown_unauthorized: 'Unknown · Rogue',
}

function TierBadge({ asset }: { asset: Asset }) {
  const tier = asset.software?.classification_tier as string | undefined
  if (!tier) return null
  return <Badge tone={TIER_TONE[tier] ?? 'neutral'}>{TIER_LABEL[tier] ?? tier}</Badge>
}

function AppClass({ asset }: { asset: Asset }) {
  const cls = asset.software?.asset_class as string | undefined
  if (!cls || cls === 'unknown') return <span className="text-ink-500 text-xs">—</span>
  return <span className="text-xs capitalize text-ink-300">{cls.replace('_', ' ')}</span>
}

function ClassificationSummary({ assets }: { assets: Asset[] }) {
  const counts = React.useMemo(() => {
    const tiers: Record<string, number> = {}
    const classes: Record<string, number> = {}
    for (const a of assets) {
      const tier = a.software?.classification_tier as string || 'unclassified'
      const cls = a.software?.asset_class as string || 'unknown'
      tiers[tier] = (tiers[tier] ?? 0) + 1
      classes[cls] = (classes[cls] ?? 0) + 1
    }
    return { tiers, classes }
  }, [assets])

  const known = (counts.tiers.known_managed ?? 0) + (counts.tiers.known_unmanaged ?? 0)
  const unknown = (counts.tiers.unknown_authorized ?? 0) + (counts.tiers.unknown_unauthorized ?? 0)
  const rogue = counts.tiers.unknown_unauthorized ?? 0

  return (
    <div className="grid grid-cols-2 gap-3 md:grid-cols-4 mb-4">
      <Stat label="Known assets" value={known} tone="text-ok" icon={<ShieldCheck />}
        sub={`${counts.tiers.known_managed ?? 0} managed · ${counts.tiers.known_unmanaged ?? 0} unmanaged`} />
      <Stat label="Unknown assets" value={unknown} tone={unknown ? 'text-warn' : 'text-ok'} icon={<ShieldAlert />}
        sub={`${counts.tiers.unknown_authorized ?? 0} authorized · ${rogue} rogue`} />
      <Stat label="Rogue / unauthorized" value={rogue} tone={rogue ? 'text-crit' : 'text-ok'} icon={<ShieldAlert />}
        sub={rogue ? 'Investigate immediately' : 'None detected'} />
      <Stat label="Application classes" value={Object.keys(counts.classes).length} tone="text-accent" icon={<Boxes />}
        sub={Object.entries(counts.classes).filter(([k]) => k !== 'unknown').sort((a, b) => b[1] - a[1]).slice(0, 2).map(([k, v]) => `${v} ${k.replace('_', ' ')}`).join(' · ') || 'classifying…'} />
    </div>
  )
}

export default function Assets() {
  const { data, error, reload } = useApi<Asset[]>('/api/assets', ['asset', 'reset'], 300)
  const [q, setQ] = React.useState('')
  const [cat, setCat] = React.useState('')
  const [status, setStatus] = React.useState('')
  const [crit, setCrit] = React.useState('')
  const [tier, setTier] = React.useState('')
  const [sel, setSel] = React.useState<string | null>(null)

  // Memoised filter — avoids re-filtering on every keystroke re-render of unrelated state
  const rows = React.useMemo(() => {
    if (!data) return []
    const ql = q.toLowerCase()
    return data.filter((a) =>
      (!ql || [a.id, a.hostname, a.ip, a.asset_type, a.owner, a.software?.asset_class].join(' ').toLowerCase().includes(ql)) &&
      (!cat || a.category === cat) &&
      (!status || a.status === status) &&
      (!crit || a.criticality === crit) &&
      (!tier || (a.software?.classification_tier as string) === tier)
    )
  }, [data, q, cat, status, crit, tier])

  const statuses = React.useMemo(() => [...new Set((data ?? []).map((a) => a.status))], [data])

  return (
    <div className="space-y-4">
      <PageHeader title="Enterprise Asset Inventory"
        subtitle="Discovered live from this machine: processes, sockets, routing table, ARP neighbours and (optionally) Google Cloud"
        icon={<Boxes />}
        actions={<Badge tone="accent">{data?.length ?? '…'} known assets</Badge>} />
      <GcpDiscovery />
      {data && <ClassificationSummary assets={data} />}
      <Tabs defaultValue="inventory">
        <TabsList>
          <TabsTrigger value="inventory">Inventory</TabsTrigger>
          <TabsTrigger value="classification">Classification</TabsTrigger>
          <TabsTrigger value="telemetry">Telemetry explorer</TabsTrigger>
        </TabsList>

        <TabsContent value="inventory">
          <Card>
            <div className="flex flex-wrap items-center gap-2 border-b border-ink-700/70 p-3">
              <div className="relative w-56">
                <Search className="absolute left-2.5 top-2 size-4 text-ink-400" />
                <Input aria-label="Search assets" className="pl-8" placeholder="Search host, IP, type…" value={q} onChange={(e) => setQ(e.target.value)} />
              </div>
              <Select aria-label="Category" value={cat} onChange={(e) => setCat(e.target.value)}>
                <option value="">All categories</option>
                {['server', 'cloud', 'network', 'ot', 'identity', 'service', 'process', 'workload', 'remote'].map((c) => <option key={c}>{c}</option>)}
              </Select>
              <Select aria-label="Status" value={status} onChange={(e) => setStatus(e.target.value)}>
                <option value="">All statuses</option>
                {statuses.map((c) => <option key={c}>{c}</option>)}
              </Select>
              <Select aria-label="Criticality" value={crit} onChange={(e) => setCrit(e.target.value)}>
                <option value="">All criticality</option>
                {['critical', 'high', 'medium', 'low'].map((c) => <option key={c}>{c}</option>)}
              </Select>
              <Select aria-label="Classification tier" value={tier} onChange={(e) => setTier(e.target.value)}>
                <option value="">All tiers</option>
                {Object.keys(TIER_LABEL).map((t) => <option key={t} value={t}>{TIER_LABEL[t]}</option>)}
              </Select>
              <span className="ml-auto text-xs text-ink-400">{rows.length} shown</span>
            </div>
            {error
              ? <div className="p-4"><ErrorState message={error} onRetry={reload} /></div>
              : !data
                ? <div className="space-y-2 p-4">{Array.from({ length: 8 }).map((_, i) => <Skeleton key={i} className="h-8" />)}</div>
                : (
                  <DataTable rows={rows} rowKey={(a) => a.id} onRowClick={(a) => setSel(a.id)}
                    initialSort={{ key: 'criticality', dir: 1 }}
                    columns={[
                      { key: 'hostname', header: 'Asset', render: (a) => <div className="flex items-center gap-2"><CategoryIcon category={a.category} className="text-ink-400" /><div><div className="font-medium text-ink-100">{a.hostname}</div><div className="font-mono text-[11px] text-ink-500">{a.id}</div></div></div> },
                      { key: 'asset_type', header: 'Type', render: (a) => <span className="text-xs">{a.asset_type}</span> },
                      { key: 'ip', header: 'IP', render: (a) => <span className="font-mono text-xs">{a.ip ?? '—'}</span> },
                      { key: 'zone', header: 'Zone', render: (a) => <span className="text-xs uppercase text-ink-300">{a.zone}</span> },
                      { key: 'asset_class', header: 'App class', render: (a) => <AppClass asset={a} /> },
                      { key: 'classification_tier', header: 'Governance Tier', render: (a) => <TierBadge asset={a} /> },
                      { key: 'risk_score', header: 'Risk', render: (a) => {
                        const r = Number(a.software?.risk_score ?? 0)
                        return <span className={cn('font-mono text-xs font-semibold', r >= 75 ? 'text-crit' : r >= 50 ? 'text-warn' : 'text-ok')}>{r}</span>
                      }, sort: (a) => -Number(a.software?.risk_score ?? 0) },
                      { key: 'criticality', header: 'Criticality', render: (a) => <CritBadge value={a.criticality} />, sort: (a) => ['critical', 'high', 'medium', 'low'].indexOf(a.criticality) },
                      { key: 'status', header: 'Status', render: (a) => <StatusBadge value={a.status} /> },
                      { key: 'owner', header: 'Owner', render: (a) => a.owner ?? <span className="text-warn">Ownership gap</span> },
                      { key: 'open_vulns', header: 'Vulns', render: (a) => a.open_vulns ? <span className="font-mono text-high">{a.open_vulns}</span> : <span className="text-ink-500">0</span> },
                    ]} />
                )}
          </Card>
        </TabsContent>

        <TabsContent value="classification">
          <ClassificationBreakdown assets={data ?? []} onSelect={setSel} />
        </TabsContent>

        <TabsContent value="telemetry"><TelemetryExplorer /></TabsContent>
      </Tabs>
      <AssetDrawer assetId={sel} onClose={() => setSel(null)} />
    </div>
  )
}

function ClassificationBreakdown({ assets, onSelect }: { assets: Asset[]; onSelect: (id: string) => void }) {
  const tiers = React.useMemo(() => {
    const groups: Record<string, Asset[]> = {}
    for (const a of assets) {
      const t = (a.software?.classification_tier as string) || 'unclassified'
      if (!groups[t]) groups[t] = []
      groups[t].push(a)
    }
    return groups
  }, [assets])

  const tierOrder = ['unknown_unauthorized', 'known_unmanaged', 'unknown_authorized', 'known_managed', 'unclassified']

  return (
    <div className="space-y-4">
      {tierOrder.filter((t) => tiers[t]?.length).map((t) => (
        <Card key={t}>
          <CardHeader
            title={TIER_LABEL[t] ?? t}
            subtitle={`${tiers[t].length} asset${tiers[t].length !== 1 ? 's' : ''}`}
            icon={t === 'unknown_unauthorized' ? <ShieldAlert className="text-crit" /> : t === 'known_managed' ? <ShieldCheck className="text-ok" /> : <Boxes />}
          />
          <DataTable rows={tiers[t]} rowKey={(a) => a.id} onRowClick={(a) => onSelect(a.id)} dense columns={[
            { key: 'hostname', header: 'Asset', render: (a) => <div className="flex items-center gap-2"><CategoryIcon category={a.category} className="text-ink-400" /><span className="font-medium text-ink-100">{a.hostname}</span></div> },
            { key: 'asset_class', header: 'App class', render: (a) => <AppClass asset={a} /> },
            { key: 'ip', header: 'IP', render: (a) => <span className="font-mono text-xs">{a.ip ?? '—'}</span> },
            { key: 'zone', header: 'Zone', render: (a) => <span className="text-xs uppercase text-ink-300">{a.zone}</span> },
            { key: 'owner', header: 'Owner', render: (a) => a.owner ?? <span className="text-warn text-xs">No owner</span> },
            { key: 'status', header: 'Status', render: (a) => <StatusBadge value={a.status} /> },
            { key: 'open_vulns', header: 'Vulns', render: (a) => a.open_vulns ? <span className="font-mono text-high">{a.open_vulns}</span> : <span className="text-ink-500">0</span> },
          ]} />
        </Card>
      ))}
    </div>
  )
}

function TelemetryExplorer() {
  const [source, setSource] = React.useState('')
  const [parsed, setParsed] = React.useState('')
  const [q, setQ] = React.useState('')
  const params = React.useMemo(() => {
    const p = new URLSearchParams({ limit: '200' })
    if (source) p.set('source', source)
    if (parsed) p.set('parsed', parsed)
    if (q) p.set('q', q)
    return p.toString()
  }, [source, parsed, q])
  const { data } = useApi(`/api/telemetry?${params}`, ['reset', 'registry', 'graph'], 400)
  return (
    <Card>
      <div className="flex flex-wrap items-center gap-2 border-b border-ink-700/70 p-3">
        <Radio className="size-4 text-accent" />
        <Select aria-label="Source" value={source} onChange={(e) => setSource(e.target.value)}>
          <option value="">All sources</option>
          {['gcp_vpc_flow_raw', 'dhcp', 'dns', 'edr', 'cloud_inventory', 'ot_passive', 'ot_passive_raw', 'auth', 'netflow', 'config', 'fim', 'vuln_scan',
            'windows_eventlog', 'socket_inventory', 'netconn', 'autoruns'].map((s) => <option key={s}>{s}</option>)}
        </Select>
        <Select aria-label="Parsed" value={parsed} onChange={(e) => setParsed(e.target.value)}>
          <option value="">Parsed + unparsed</option><option value="true">Parsed</option><option value="false">Unsupported (unparsed)</option>
        </Select>
        <Input aria-label="Search telemetry" className="w-56" placeholder="Search event, asset, raw…" value={q} onChange={(e) => setQ(e.target.value)} />
        <span className="ml-auto text-xs text-ink-400">{data?.total ?? '…'} events</span>
      </div>
      <div className="max-h-[620px] overflow-y-auto">
        <DataTable rows={data?.items ?? []} rowKey={(t: any) => t.id} dense columns={[
          { key: 'ts', header: 'Time', render: (t: any) => <span className="font-mono text-[11px] text-ink-400">{fmtDateTime(t.ts)}</span> },
          { key: 'source', header: 'Source', render: (t: any) => <span className="font-mono text-xs">{t.source}</span> },
          { key: 'event_type', header: 'Event' },
          { key: 'asset_id', header: 'Asset', render: (t: any) => <span className="font-mono text-xs">{t.asset_id ?? '—'}</span> },
          { key: 'parser', header: 'Parser', render: (t: any) => t.parsed ? <span className="text-xs text-ink-300">{t.parser}</span> : <Badge tone="warn">unsupported</Badge> },
          { key: 'payload', header: 'Payload', render: (t: any) => <span className="block max-w-[520px] truncate font-mono text-[11px] text-ink-400">{t.raw && !t.parsed ? t.raw : JSON.stringify(t.payload)}</span> },
        ]} />
      </div>
    </Card>
  )
}

type GcpStatus = {
  auth_mode?: 'gcloud' | 'service_account' | null; principal?: string | null
  enabled: boolean; configured: boolean; service_account: string | null; projects: string[]; read_only: boolean
  last_sync: string | null; last_summary: any
}

function GcpDiscovery() {
  const {operate}=usePermissions()
  const { data, reload } = useApi<GcpStatus>('/api/discovery/gcp', ['asset', 'reset'], 500)
  const [busy, setBusy] = React.useState(false)
  const [res, setRes] = React.useState<any>(null)
  if (!data) return null
  const summary = res ?? data.last_summary
  const sync = async () => {
    setBusy(true)
    try { setRes(await api('/api/discovery/gcp/sync', { method: 'POST' })); reload() } finally { setBusy(false) }
  }
  return (
    <Card data-testid="gcp-discovery">
      <CardHeader title="Cloud discovery · Google Cloud" icon={<Cloud />}
        subtitle={data.configured
          ? `${data.auth_mode === 'gcloud' ? 'gcloud login' : 'Service account'} ${data.principal ?? data.service_account ?? '?'} · projects ${data.projects.join(', ') || '—'} · read-only`
          : 'Run `gcloud auth login` or set GOOGLE_APPLICATION_CREDENTIALS to enable read-only GCP asset discovery'}
        actions={operate && data.enabled && <Button size="sm" variant="outline" disabled={busy} onClick={sync} data-testid="gcp-sync"><RefreshCw className={busy ? 'animate-spin' : ''} />{busy ? 'Syncing…' : 'Sync GCP'}</Button>} />
      {summary && (
        <CardBody className="space-y-2 text-sm">
          <div className="flex flex-wrap items-center gap-2">
            {summary.ok ? <Badge tone="ok">Synced</Badge> : summary.partial ? <Badge tone="warn">Partial</Badge> : summary.skipped ? <Badge tone="neutral">Not configured</Badge> : <Badge tone="crit">Blocked</Badge>}
            {Object.entries(summary.by_type ?? {}).map(([t, n]) => <Badge key={t} tone="accent">{String(n)} × {t}</Badge>)}
            {summary.edges != null && <span className="text-xs text-ink-400">{summary.edges} relationships · {summary.exposures?.length ?? 0} internet exposures</span>}
            {data.last_sync && <span className="ml-auto text-xs text-ink-500">last sync {fmtDateTime(data.last_sync)}</span>}
          </div>
          {(summary.errors ?? []).length > 0 && (
            <div className="rounded-lg border border-warn/30 bg-warn/[0.06] p-3 text-xs" data-testid="gcp-errors">
              <div className="mb-1 font-semibold text-warn">GCP API access denied: no cloud assets could be read</div>
              <ul className="space-y-0.5 text-ink-300">
                {summary.errors.map((e: any, i: number) => <li key={i}><span className="font-mono text-ink-200">{e.project}/{e.resource}</span> · HTTP {e.status} · {e.message}</li>)}
              </ul>
              {summary.errors[0]?.hint && <div className="mt-2 text-ink-200">Fix: {summary.errors[0].hint}</div>}
            </div>
          )}
        </CardBody>
      )}
    </Card>
  )
}
