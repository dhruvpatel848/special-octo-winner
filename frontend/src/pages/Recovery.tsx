import { Archive, DatabaseBackup, FileCheck2, LifeBuoy } from 'lucide-react'
import { DataTable, StatusBadge, VerdictBadge } from '@/components/domain'
import { InsightBlock, ServiceHealth } from '@/components/mission/Widgets'
import { Badge } from '@/components/ui/badge'
import { Card, CardBody, CardHeader } from '@/components/ui/card'
import { Empty, KV, PageHeader } from '@/components/ui/misc'
import { useApi } from '@/lib/api'
import { useMission } from '@/lib/mission'
import { fmtDateTime } from '@/lib/utils'

export default function Recovery() {
  const { mission } = useMission()
  const { data: backups } = useApi<any[]>('/api/backups', ['reset'])
  const { data: wl } = useApi<any>('/api/host/workload', ['evidence', 'reset', 'service', 'detection'], 500)
  const rec = mission?.state?.recovery
  const fim = wl?.fim
  return (
    <div className="space-y-4">
      <PageHeader title="Trusted Recovery" subtitle="Hash-verified golden baseline → restore → re-verify · web shells are quarantined, never deleted" icon={<LifeBuoy />} />
      <div className="grid gap-4 xl:grid-cols-3">
        <Card>
          <CardHeader title="Web root integrity (live)" subtitle="SHA-256 of every file vs the golden manifest" icon={<FileCheck2 />} actions={fim && <VerdictBadge value={fim.clean ? 'PASS' : 'FAIL'} />} />
          <CardBody className="space-y-1">
            {fim ? <>
              <KV k="Modified" v={fim.modified.join(', ') || 'none'} mono />
              <KV k="Added (unexpected)" v={fim.added.join(', ') || 'none'} mono />
              <KV k="Deleted" v={fim.deleted.join(', ') || 'none'} mono />
              <KV k="Baseline files" v={Object.keys(wl.baseline.files).length} />
              <KV k="Baseline verification" v={wl.baseline_verification.ok ? <span className="text-ok">manifest + all hashes verified</span> : <span className="text-crit">FAILED</span>} />
              <KV k="Manifest SHA-256" v={wl.baseline.manifest_sha256.slice(0, 24) + '…'} mono />
            </> : <Empty title="Loading…" />}
          </CardBody>
        </Card>
        <Card>
          <CardHeader title="Last mission restore" subtitle={mission ? mission.id : 'no mission yet'} icon={<DatabaseBackup />} />
          <CardBody className="space-y-2">
            {rec ? rec.skipped ? <p className="text-sm text-ink-300">Web root was intact: nothing restored.</p> : <>
              {rec.blocked && <div className="rounded-lg border border-crit/40 bg-crit/10 p-3 text-xs text-crit">Recovery blocked: {rec.block_reason}</div>}
              <KV k="Baseline integrity" v={rec.baseline?.ok ? <Badge tone="ok">verified</Badge> : <Badge tone="crit">failed</Badge>} />
              <KV k="Files restored" v={(rec.restored ?? []).join(', ') || '—'} mono />
              <KV k="Files quarantined" v={(rec.quarantined ?? []).length} />
              <InsightBlock insight={rec.insight} />
            </> : <Empty title="No recovery yet" hint="Runs after containment when the web root fails integrity." />}
          </CardBody>
        </Card>
        <Card>
          <CardHeader title="Service health" />
          <CardBody><ServiceHealth /></CardBody>
        </Card>
      </div>
      <Card>
        <CardHeader title="Quarantine vault" subtitle="Moved, not deleted · hash recorded at quarantine time and re-verified by assurance" icon={<Archive />} />
        <DataTable rows={[...(wl?.quarantine ?? [])].reverse()} rowKey={(q: any) => q.quarantine_path} dense empty="Quarantine is empty" columns={[
          { key: 'ts', header: 'When', render: (q: any) => <span className="whitespace-nowrap text-xs">{new Date(q.ts * 1000).toLocaleString()}</span> },
          { key: 'original_path', header: 'Original path', render: (q: any) => <span className="break-all font-mono text-[11px]">{q.original_path}</span> },
          { key: 'sha256', header: 'SHA-256', render: (q: any) => <span className="font-mono text-[11px]">{q.sha256.slice(0, 16)}…</span> },
          { key: 'size', header: 'Bytes', render: (q: any) => <span className="font-mono text-xs">{q.size}</span> },
          { key: 'reason', header: 'Reason', render: (q: any) => <span className="text-xs text-ink-300">{q.reason}</span> },
        ]} />
      </Card>
      <Card>
        <CardHeader title="Recovery sources" subtitle="Golden baselines captured by the platform on this machine" />
        <DataTable rows={backups ?? []} rowKey={(b: any) => b.id} dense columns={[
          { key: 'id', header: 'ID', render: (b: any) => <span className="font-mono text-xs">{b.id}</span> },
          { key: 'asset_id', header: 'Asset' },
          { key: 'created_at', header: 'Captured', render: (b: any) => <span className="whitespace-nowrap text-xs">{fmtDateTime(b.created_at)}</span> },
          { key: 'kind', header: 'Kind' },
          { key: 'sha256', header: 'SHA-256', render: (b: any) => <span className="font-mono text-[11px]">{b.sha256.slice(0, 16)}…</span> },
          { key: 'location', header: 'Location', render: (b: any) => <span className="break-all font-mono text-[11px] text-ink-400">{b.location}</span> },
          { key: 'status', header: 'Status', render: (b: any) => <StatusBadge value={b.status} /> },
        ]} />
      </Card>
    </div>
  )
}
