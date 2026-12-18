import { Download, ExternalLink, FileJson, FileText, ShieldCheck } from 'lucide-react'
import { Collapsible, ExecBadge, JsonView, StatusBadge, VerdictBadge } from '@/components/domain'
import { Button } from '@/components/ui/button'
import { Card, CardBody, CardHeader } from '@/components/ui/card'
import { Empty, PageHeader } from '@/components/ui/misc'
import { downloadReport, openReportTab, useApi } from '@/lib/api'
import { useMission } from '@/lib/mission'
import { cn, fmtDateTime, titleCase } from '@/lib/utils'

export default function Assurance() {
  const { mission } = useMission()
  const { data: missions } = useApi<any[]>('/api/missions', ['mission', 'reset'], 600)
  const a = mission?.state?.assurance
  const tone = a?.overall === 'PASS' ? 'border-ok/40 from-ok/10' : a?.overall === 'FAIL' ? 'border-crit/40 from-crit/10' : 'border-warn/40 from-warn/10'
  return (
    <div className="space-y-4">
      <PageHeader title="Independent Assurance Dashboard" subtitle="A fresh re-scan of this machine that trusts nothing the executing agents reported" icon={<ShieldCheck />}
        actions={mission && (
          <>
            <Button data-testid="download-report" onClick={() => downloadReport(mission.id, 'html')}><Download />Download HTML Report</Button>
            <Button variant="secondary" onClick={() => downloadReport(mission.id, 'md')}><FileText />Markdown</Button>
            <Button variant="secondary" onClick={() => downloadReport(mission.id, 'json')}><FileJson />JSON</Button>
            <Button variant="ghost" onClick={() => openReportTab(mission.id)}><ExternalLink />Preview / PDF</Button>
          </>
        )} />
      {!a ? (
        <Card><CardBody><Empty title="No assurance verdict yet" hint={mission ? 'Assurance runs after restart (or immediately after a blocked recovery).' : 'Start a mission from Mission Control.'} /></CardBody></Card>
      ) : (
        <>
          <Card className={cn('bg-gradient-to-r to-transparent', tone)}>
            <CardBody className="flex flex-wrap items-center gap-6">
              <div>
                <div className="text-[11px] uppercase tracking-wider text-ink-400">Overall verdict</div>
                <div className="mt-1" data-testid="assurance-verdict"><VerdictBadge value={a.overall} large /></div>
              </div>
              <div className="text-sm text-ink-200">
                {a.closure_allowed ? 'All mandatory checks passed — mission closure permitted.' : 'Mission closure BLOCKED: at least one mandatory verification did not pass.'}
              </div>
              <div className="ml-auto flex items-center gap-2 text-xs text-ink-400">Evidence source <ExecBadge value={a.execution} /></div>
            </CardBody>
          </Card>
          <div className="grid gap-3 md:grid-cols-2 xl:grid-cols-4">
            {a.checks.map((c: any) => (
              <Card key={c.check} className={cn(c.verdict === 'FAIL' && 'border-crit/40', c.verdict === 'INCONCLUSIVE' && 'border-warn/40')}>
                <CardBody>
                  <div className="flex items-start justify-between gap-2"><span className="text-[13px] font-medium text-ink-100">{c.check}</span><VerdictBadge value={c.verdict} /></div>
                  <div className="mt-1 text-[11px] text-ink-400">{c.mandatory ? 'Mandatory' : 'Advisory'}</div>
                  <details className="mt-2"><summary className="cursor-pointer text-xs text-accent">Evidence</summary><JsonView data={c.evidence} maxHeight="max-h-56" /></details>
                </CardBody>
              </Card>
            ))}
          </div>
        </>
      )}
      <Card>
        <CardHeader title="Mission history & reports" />
        <CardBody className="space-y-2">
          {(missions ?? []).map((m) => (
            <Collapsible key={m.id} title={<span className="flex items-center gap-3"><span className="font-mono text-xs text-ink-400">{m.id}</span>{m.scenario.startsWith('live') ? 'Live host defense' : titleCase(m.scenario)}<StatusBadge value={m.outcome ?? m.status} /></span>}
              right={<span className="text-xs text-ink-500">{fmtDateTime(m.started_at)}{m.summary?.trigger?.source === 'monitor' ? ' · autonomous' : ''}</span>}>
              <div className="flex flex-wrap gap-2">
                <Button size="sm" variant="secondary" onClick={() => downloadReport(m.id, 'html')}><Download />HTML report</Button>
                <Button size="sm" variant="ghost" onClick={() => downloadReport(m.id, 'md')}>Markdown</Button>
                <Button size="sm" variant="ghost" onClick={() => downloadReport(m.id, 'json')}>JSON</Button>
                <Button size="sm" variant="ghost" onClick={() => openReportTab(m.id)}><ExternalLink />Preview</Button>
                {m.error && <span className="text-xs text-crit">{m.error}</span>}
              </div>
            </Collapsible>
          ))}
          {!missions?.length && <Empty title="No missions recorded" />}
        </CardBody>
      </Card>
    </div>
  )
}
