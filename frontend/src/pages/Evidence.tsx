import { Download, ExternalLink, FileSearch, ScrollText } from 'lucide-react'
import * as React from 'react'
import { useSearchParams } from 'react-router-dom'
import { DataTable, ExecBadge, JsonView, StatusBadge } from '@/components/domain'
import { Badge } from '@/components/ui/badge'
import { Button } from '@/components/ui/button'
import { Card } from '@/components/ui/card'
import { Input, Select } from '@/components/ui/input'
import { PageHeader } from '@/components/ui/misc'
import { Sheet } from '@/components/ui/sheet'
import { Tabs, TabsContent, TabsList, TabsTrigger } from '@/components/ui/tabs'
import { downloadReport, openReportTab, useApi } from '@/lib/api'
import { useMission } from '@/lib/mission'
import { fmtDateTime, fmtTime, titleCase } from '@/lib/utils'

export default function Evidence() {
  const { mission } = useMission()
  const [params, setParams] = useSearchParams()
  const evidenceId = params.get('id')
  const [scope, setScope] = React.useState<'current' | 'all'>('current')
  const mid = scope === 'current' ? mission?.id : undefined
  return (
    <div className="space-y-4">
      <PageHeader title="Evidence, Audit Logs & Reports" subtitle="Every action, decision and verification persisted in SQLite with SHA-256 evidence digests" icon={<FileSearch />}
        actions={<Select aria-label="Scope" value={scope} onChange={(e) => setScope(e.target.value as any)}><option value="current">Current mission</option><option value="all">All missions</option></Select>} />
      <Tabs defaultValue="evidence">
        <TabsList><TabsTrigger value="evidence">Evidence</TabsTrigger><TabsTrigger value="audit">Audit log</TabsTrigger><TabsTrigger value="reports">Reports</TabsTrigger></TabsList>
        <TabsContent value="evidence"><EvidenceTab missionId={mid} evidenceId={evidenceId} clearEvidence={() => setParams({}, { replace: true })} /></TabsContent>
        <TabsContent value="audit"><AuditTab missionId={mid} /></TabsContent>
        <TabsContent value="reports"><ReportsTab /></TabsContent>
      </Tabs>
    </div>
  )
}

function EvidenceTab({ missionId, evidenceId, clearEvidence }: { missionId?: string; evidenceId: string | null; clearEvidence: () => void }) {
  const { data } = useApi<any[]>(`/api/evidence${missionId ? `?mission_id=${missionId}` : ''}`, ['evidence', 'reset'], 500)
  const record = useApi<any[]>(evidenceId ? `/api/evidence?evidence_id=${encodeURIComponent(evidenceId)}` : null)
  const [exec, setExec] = React.useState('')
  const [result, setResult] = React.useState('')
  const [q, setQ] = React.useState('')
  const [selected, setSel] = React.useState<any | null>(null)
  const sel = evidenceId ? record.data?.find(row => row.id === evidenceId) : selected
  const rows = (data ?? []).filter((e) => (!exec || e.execution === exec) && (!result || e.result === result) && (!q || (e.title + e.stage + (e.asset_id ?? '')).toLowerCase().includes(q.toLowerCase())))
  return (
    <Card>
      <div className="flex flex-wrap gap-2 border-b border-ink-700/70 p-3">
        <Input aria-label="Search evidence" className="w-64" placeholder="Search evidence…" value={q} onChange={(e) => setQ(e.target.value)} />
        <Select aria-label="Execution" value={exec} onChange={(e) => setExec(e.target.value)}><option value="">All execution types</option>{['host', 'recommendation', 'system', 'llm'].map((s) => <option key={s}>{s}</option>)}</Select>
        <Select aria-label="Result" value={result} onChange={(e) => setResult(e.target.value)}><option value="">All results</option>{['pass', 'fail', 'info', 'inconclusive'].map((s) => <option key={s}>{s}</option>)}</Select>
        <span className="ml-auto self-center text-xs text-ink-400">{rows.length} records</span>
      </div>
      <DataTable rows={rows} rowKey={(e: any) => e.id} onRowClick={setSel} columns={[
        { key: 'ts', header: 'Time', render: (e: any) => <span className="font-mono text-[11px] text-ink-400">{fmtTime(e.ts)}</span> },
        { key: 'stage', header: 'Stage', render: (e: any) => <span className="text-xs">{titleCase(e.stage)}</span> },
        { key: 'title', header: 'Evidence', render: (e: any) => <span className="text-ink-100">{e.title}</span> },
        { key: 'execution', header: 'Execution', render: (e: any) => <ExecBadge value={e.execution} /> },
        { key: 'result', header: 'Result', render: (e: any) => <Badge tone={e.result === 'pass' ? 'ok' : e.result === 'fail' ? 'crit' : e.result === 'inconclusive' ? 'warn' : 'neutral'}>{e.result}</Badge> },
        { key: 'sha256', header: 'Digest', render: (e: any) => <span className="font-mono text-[10px] text-ink-500">{e.sha256.slice(0, 12)}</span> },
      ]} />
      {evidenceId && (record.error || (!record.loading && record.data?.length === 0)) && (
        <p role="alert" className="p-3 text-sm text-warn">This evidence record is unavailable.</p>
      )}
      <Sheet open={!!sel} onOpenChange={(open) => {
        if (!open) {
          if (evidenceId) clearEvidence()
          setSel(null)
        }
      }} title={sel?.title} subtitle={sel ? `${sel.id} · sha256 ${sel.sha256}` : undefined} width="max-w-2xl">
        {sel && <div className="space-y-3"><div className="flex gap-2"><ExecBadge value={sel.execution} /><Badge>{sel.result}</Badge>{sel.asset_id && <Badge tone="accent">{sel.asset_id}</Badge>}</div><JsonView data={sel.data} maxHeight="max-h-[70vh]" /></div>}
      </Sheet>
    </Card>
  )
}

function AuditTab({ missionId }: { missionId?: string }) {
  const [kind, setKind] = React.useState('')
  const [q, setQ] = React.useState('')
  const params = new URLSearchParams({ limit: '800' })
  if (missionId) params.set('mission_id', missionId)
  if (kind) params.set('kind', kind)
  if (q) params.set('q', q)
  const { data } = useApi<any[]>(`/api/audit?${params}`, ['audit', 'reset'], 700)
  const [sel, setSel] = React.useState<any | null>(null)
  return (
    <Card>
      <div className="flex flex-wrap gap-2 border-b border-ink-700/70 p-3">
        <Input aria-label="Search audit log" className="w-64" placeholder="Search messages…" value={q} onChange={(e) => setQ(e.target.value)} />
        <Select aria-label="Kind" value={kind} onChange={(e) => setKind(e.target.value)}><option value="">All kinds</option>{['stage', 'tool', 'decision', 'evidence', 'approval', 'llm', 'system', 'error'].map((s) => <option key={s}>{s}</option>)}</Select>
        <span className="ml-auto self-center text-xs text-ink-400">{data?.length ?? 0} entries (newest first)</span>
      </div>
      <div className="max-h-[640px] overflow-y-auto">
        <DataTable rows={data ?? []} rowKey={(e: any) => e.id} dense onRowClick={setSel} columns={[
          { key: 'id', header: '#', render: (e: any) => <span className="font-mono text-[11px] text-ink-500">{e.id}</span> },
          { key: 'ts', header: 'Time', render: (e: any) => <span className="font-mono text-[11px] text-ink-400">{fmtTime(e.ts)}</span> },
          { key: 'kind', header: 'Kind', render: (e: any) => <Badge tone={e.kind === 'error' ? 'crit' : e.kind === 'decision' ? 'warn' : e.kind === 'tool' ? 'accent' : 'neutral'}>{e.kind}</Badge> },
          { key: 'agent', header: 'Agent', render: (e: any) => <span className="text-xs text-ink-400">{e.agent ?? '—'}</span> },
          { key: 'message', header: 'Message', render: (e: any) => <span className="block max-w-[640px] truncate text-[12.5px] text-ink-100">{e.message}</span> },
          { key: 'execution', header: 'Exec', render: (e: any) => <ExecBadge value={e.execution} /> },
        ]} />
      </div>
      <Sheet open={!!sel} onOpenChange={(o) => !o && setSel(null)} title={sel?.message} subtitle={sel ? `#${sel.id} · ${sel.kind} · ${sel.stage ?? ''}` : undefined} width="max-w-2xl">
        {sel && <JsonView data={sel} maxHeight="max-h-[75vh]" />}
      </Sheet>
    </Card>
  )
}

function ReportsTab() {
  const { data } = useApi<any[]>('/api/missions', ['mission', 'reset'], 600)
  return (
    <Card>
      <DataTable rows={data ?? []} rowKey={(m: any) => m.id} empty="No missions yet" columns={[
        { key: 'id', header: 'Mission', render: (m: any) => <span className="font-mono text-xs">{m.id}</span> },
        { key: 'scenario', header: 'Scenario', render: (m: any) => titleCase(m.scenario) },
        { key: 'outcome', header: 'Outcome', render: (m: any) => <StatusBadge value={m.outcome ?? m.status} /> },
        { key: 'sim', header: 'Sim recovery', render: (m: any) => <span className="font-mono text-xs">{m.sim_recovery_minutes} / 15 min</span> },
        { key: 'started_at', header: 'Started', render: (m: any) => <span className="text-xs">{fmtDateTime(m.started_at)}</span> },
        { key: 'dl', header: 'Download', render: (m: any) => (
          <div className="flex flex-wrap gap-1">
            <Button size="sm" variant="secondary" onClick={() => downloadReport(m.id, 'html')}><Download />HTML</Button>
            <Button size="sm" variant="ghost" onClick={() => downloadReport(m.id, 'md')}><ScrollText />MD</Button>
            <Button size="sm" variant="ghost" onClick={() => downloadReport(m.id, 'json')}>JSON</Button>
            <Button size="sm" variant="ghost" onClick={() => openReportTab(m.id)} title="Preview / Save PDF"><ExternalLink /></Button>
          </div>
        ) },
      ]} />
    </Card>
  )
}
