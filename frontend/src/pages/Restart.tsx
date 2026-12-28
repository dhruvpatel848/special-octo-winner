import { CheckCircle2, ExternalLink, Power, Server, XCircle } from 'lucide-react'
import { StatusBadge } from '@/components/domain'
import { Badge } from '@/components/ui/badge'
import { Card, CardBody, CardHeader } from '@/components/ui/card'
import { Empty, KV, PageHeader } from '@/components/ui/misc'
import { useApi } from '@/lib/api'
import { useMission } from '@/lib/mission'
import { cn, titleCase } from '@/lib/utils'

export default function Restart() {
  const { mission } = useMission()
  const { data: wl } = useApi<any>('/api/host/workload', ['service', 'reset', 'evidence', 'detection'], 500)
  const rs = mission?.state?.restart
  const gate = rs?.gate?.checks ?? rs?.gate ?? {}
  return (
    <div className="space-y-4">
      <PageHeader title="Restart Authorization" subtitle="A compromised service is never restarted: containment, trusted content and policy must all pass first" icon={<Power />} />
      <div className="grid gap-4 xl:grid-cols-3">
        <Card>
          <CardHeader title="Restart gate" subtitle="All conditions must hold" />
          <CardBody>
            {rs ? (
              <div className="space-y-2">
                <div className={cn('flex items-center gap-2 rounded-lg border p-3 text-sm', rs.authorised ? 'border-ok/40 bg-ok/10 text-ok' : 'border-crit/40 bg-crit/10 text-crit')}>
                  {rs.authorised ? <CheckCircle2 className="size-4" /> : <XCircle className="size-4" />}{rs.authorised ? 'Restart authorised' : 'Restart NOT authorised'}
                </div>
                {Object.entries(gate).map(([k, v]: any) => (
                  <div key={k} className="flex items-center justify-between rounded-md border border-ink-750 px-3 py-2 text-[13px]"><span>{titleCase(k)}</span>{v ? <Badge tone="ok">satisfied</Badge> : <Badge tone="crit">failed</Badge>}</div>
                ))}
              </div>
            ) : mission?.state?.recovery?.blocked ? (
              <div className="rounded-lg border border-crit/40 bg-crit/10 p-3 text-sm text-crit">Restart skipped: recovery was blocked ({mission.state.recovery.block_reason}).</div>
            ) : <Empty title="Restart gate not evaluated yet" />}
          </CardBody>
        </Card>
        <Card>
          <CardHeader title="Operations" subtitle="What the restart agent actually did" />
          <CardBody className="space-y-2">
            {rs?.operations?.length ? rs.operations.map((o: any, i: number) => (
              <div key={i} className="flex flex-wrap items-center gap-2 rounded-md border border-ink-750 bg-ink-900/50 px-3 py-2 text-xs">
                <Badge tone="accent">{o.op}</Badge>
                {o.pid && <span className="text-ink-300">new PID {o.pid}</span>}
                {o.up !== undefined && <span className={o.up ? 'text-ok' : 'text-crit'}>{o.up ? 'HTTP 200' : 'down'}</span>}
                {o.content_matches_baseline !== undefined && <span className={o.content_matches_baseline ? 'text-ok' : 'text-crit'}>{o.content_matches_baseline ? 'serving golden content' : 'content mismatch'}</span>}
              </div>
            )) : <Empty title="No restart operations yet" />}
          </CardBody>
        </Card>
        <Card>
          <CardHeader title="Operations Portal" subtitle="The protected workload on this machine" icon={<Server />}
            actions={wl?.health && <StatusBadge value={wl.health.up ? 'operational' : 'down'} />} />
          <CardBody>
            {wl?.health ? <>
              <KV k="URL" v={<a href={wl.url} target="_blank" rel="noreferrer" className="inline-flex items-center gap-1 text-accent hover:underline">{wl.url}<ExternalLink className="size-3" /></a>} />
              <KV k="PID" v={wl.health.pid ?? '—'} mono />
              <KV k="Content SHA-256" v={wl.health.content_sha256 ? wl.health.content_sha256.slice(0, 20) + '…' : '—'} mono />
              <KV k="Matches baseline" v={!wl.baseline?.files?.['index.html'] || !wl.health.content_sha256 ? 'Unknown' : wl.health.content_sha256 === wl.baseline.files['index.html'] ? <span className="text-ok">yes</span> : <span className="text-crit">no</span>} />
              <KV k="Account lockout" v={wl.config.lockout_threshold ? `after ${wl.config.lockout_threshold} failures` : <span className="text-warn">disabled</span>} />
            </> : <Empty title={wl?.enabled === false ? 'Protected workload disabled' : wl ? 'Health unavailable' : 'Loading…'} />}
          </CardBody>
        </Card>
      </div>
    </div>
  )
}
