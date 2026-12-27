import { Impact, type Plan } from '../FixReview'
import { usePermissions, useSession } from '@/lib/session'
import { AnimatePresence, motion } from 'framer-motion'
import { CheckCircle2, Clock, Gavel, Lightbulb, ShieldQuestion, Sparkles, Wrench, XCircle } from 'lucide-react'
import * as React from 'react'
import { Badge } from '@/components/ui/badge'
import { Button } from '@/components/ui/button'
import { Input } from '@/components/ui/input'
import { Empty } from '@/components/ui/misc'
import { CritBadge, ExecBadge, JsonView, ProgressBar, StatusBadge } from '@/components/domain'
import { api, useApi, type Approval } from '@/lib/api'
import { type ToolCall } from '@/lib/live'
import { cn, fmtClock, fmtMoney, fmtTime, titleCase } from '@/lib/utils'

export const RECOVERY_PHASES = [
  { from: 0, to: 3, label: 'Confirm containment · select clean recovery point', key: 'confirm_containment' },
  { from: 3, to: 6, label: 'Restore identity & network dependencies', key: 'restore_identity_network' },
  { from: 6, to: 11, label: 'Restore database & application', key: 'restore_database_application' },
  { from: 11, to: 14, label: 'Validate business transactions', key: 'validate_business_transactions' },
  { from: 14, to: 15, label: 'Independent assurance', key: 'independent_assurance' },
]

export function RecoveryClock({ simMinute, blocked, size = 150, started }: { simMinute: number; blocked?: boolean; size?: number; started: boolean }) {
  const remaining = Math.max(0, 15 - simMinute)
  const pct = Math.min(1, simMinute / 15)
  const r = size / 2 - 9
  const c = 2 * Math.PI * r
  const color = blocked ? '#f87171' : simMinute >= 15 ? '#34d399' : '#22d3ee'
  return (
    <div className="relative" style={{ width: size, height: size }} data-testid="recovery-clock">
      <svg width={size} height={size} className="-rotate-90">
        <circle cx={size / 2} cy={size / 2} r={r} stroke="#18253f" strokeWidth={7} fill="none" />
        {RECOVERY_PHASES.map((p) => (
          <circle key={p.key} cx={size / 2} cy={size / 2} r={r + 6} stroke="#22314f" strokeWidth={1.5} fill="none"
            strokeDasharray={`${(c * 1.04 * (p.to - p.from)) / 15 - 3} ${c * 2}`} strokeDashoffset={-(c * 1.04 * p.from) / 15} />
        ))}
        <circle cx={size / 2} cy={size / 2} r={r} stroke={color} strokeWidth={7} fill="none" strokeLinecap="round"
          strokeDasharray={c} strokeDashoffset={c * (1 - pct)} style={{ transition: 'stroke-dashoffset 0.8s ease, stroke 0.4s' }} />
      </svg>
      <div className="absolute inset-0 flex flex-col items-center justify-center">
        <span className="text-[10px] uppercase tracking-wider text-ink-400">{blocked ? 'Blocked' : started ? 'Remaining' : 'Objective'}</span>
        <span className="font-mono text-2xl font-semibold tabular-nums" style={{ color }}>{fmtClock(started ? remaining : 15)}</span>
        <span className="text-[10px] text-ink-400">simulated · T+{simMinute.toFixed(1)}m</span>
      </div>
    </div>
  )
}

export function ApprovalCard({ a, compact }: { a: Approval; compact?: boolean }) {
  const [busy, setBusy] = React.useState(false)
  const [comment, setComment] = React.useState('')
  const [err, setErr] = React.useState<string | null>(null)
  const {approve}=usePermissions()
  const {principal}=useSession()
  const review=a.kind==='asset_fix'
  const own=review && a.payload.requested_by===principal
  const decide = async (decision: 'approved' | 'rejected') => {
    setBusy(true)
    setErr(null)
    try {
      await api(`/api/approvals/${a.id}`, { method: 'POST', json: { decision, comment: comment || undefined } })
    } catch (e) {
      setErr((e as Error).message)
    } finally {
      setBusy(false)
    }
  }
  return (
    <motion.div layout initial={{ opacity: 0, y: -6 }} animate={{ opacity: 1, y: 0 }}
      className="rounded-xl border border-warn/40 bg-gradient-to-r from-warn/[0.08] to-transparent p-4" data-testid="approval-card">
      <div className={cn("flex flex-wrap items-start gap-3",review?"flex-col":"md:flex-nowrap")}>
        <div className="rounded-lg bg-warn/15 p-2 text-warn"><Gavel className="size-4" /></div>
        <div className="min-w-0 flex-1">
          <div className="flex flex-wrap items-center gap-2">
            <h4 className="text-sm font-semibold text-ink-100">{a.title}</h4>
            <Badge tone="warn">{titleCase(a.kind)}</Badge>
            {a.policy_id && <Badge tone="neutral">{a.policy_id}</Badge>}
            <CritBadge value={a.risk} />
          </div>
          {(!review || compact) && <p className="mt-1 text-[13px] text-ink-300">{a.description}</p>}
          {review && <div className="my-3 space-y-2 text-sm [overflow-wrap:anywhere]">
            <p>{a.id} · Requested by {a.payload.requested_by}</p>
            {a.status==="pending" && a.payload.expires_at && <p>Review by {new Date(a.payload.expires_at).toLocaleString()}</p>}
            {a.payload.note && <p>Requester note · {a.payload.note}</p>}
            {!compact && <Impact plan={a.payload as Plan}/>}
            {own && a.status==='pending' && <p className="text-warn">Another reviewer must decide your request.</p>}
            {a.comment && <p>Decision note · {a.comment}</p>}
          </div>}
          {!compact && a.payload?.action && (
            <p className="mt-1 text-xs text-ink-400">Proposed: <span className="font-mono">{a.payload.action.type}</span> on <span className="font-mono">{a.payload.action.asset_id}</span> · execution {a.payload.action.execution}</p>
          )}
        </div>
        {a.status === 'pending' ? (
          <div className="flex w-full flex-col gap-2 sm:w-auto">
            {!compact && <Input maxLength={review?1000:undefined} placeholder="Decision comment (optional)" value={comment} onChange={(e) => setComment(e.target.value)} className="sm:w-64" />}
            <div className="flex gap-2">
              <Button variant="success" disabled={!approve || own || busy} onClick={() => decide('approved')} data-testid="approve"><CheckCircle2 />Approve</Button>
              <Button variant="danger" disabled={!approve || own || busy} onClick={() => decide('rejected')} data-testid="reject"><XCircle />Reject</Button>
            </div>
            {err && <span className="text-xs text-crit">{err}</span>}
          </div>
        ) : (
          <div className="shrink-0 whitespace-nowrap text-right text-xs text-ink-400"><StatusBadge value={a.status} /><div className="mt-1">{a.decided_at ? `${a.decided_by ?? 'system'} · ${fmtTime(a.decided_at)}` : 'not decided'}</div></div>
        )}
      </div>
    </motion.div>
  )
}

export function PendingApprovals({ missionId }: { missionId?: string }) {
  const { data } = useApi<Approval[]>('/api/approvals?status=pending', ['approval', 'mission', 'reset'], 150)
  const list = (data ?? []).filter((a) => !missionId || a.mission_id === missionId)
  return (
    <AnimatePresence>
      {list.map((a) => <ApprovalCard key={a.id} a={a} />)}
    </AnimatePresence>
  )
}

const KIND_STYLE: Record<string, { icon: React.ReactNode; color: string }> = {
  decision: { icon: <Lightbulb className="size-3.5" />, color: 'text-warn' },
  tool: { icon: <Wrench className="size-3.5" />, color: 'text-accent' },
  evidence: { icon: <CheckCircle2 className="size-3.5" />, color: 'text-ok' },
  llm: { icon: <Sparkles className="size-3.5" />, color: 'text-violet' },
  approval: { icon: <Gavel className="size-3.5" />, color: 'text-warn' },
  stage: { icon: <Clock className="size-3.5" />, color: 'text-ink-400' },
  error: { icon: <XCircle className="size-3.5" />, color: 'text-crit' },
  system: { icon: <ShieldQuestion className="size-3.5" />, color: 'text-ink-300' },
}

export function LiveFeed({ events, filter, className }: { events: any[]; filter: string; className?: string }) {
  const list = React.useMemo(() => {
    const f = events.filter((e) => filter === 'all' ? e.kind !== 'stage' : e.kind === filter)
    return f.slice(-150).reverse()
  }, [events, filter])
  if (!list.length) return <Empty title="Waiting for agent activity" hint="Start a demo mission to stream real agent decisions, tool executions and evidence." />
  return (
    <div className={cn('space-y-1.5', className)} data-testid="live-feed">
      <AnimatePresence initial={false}>
        {list.map((e) => {
          const st = KIND_STYLE[e.kind] ?? KIND_STYLE.system
          return (
            <motion.div key={e.id} layout="position" initial={{ opacity: 0, x: 12 }} animate={{ opacity: 1, x: 0 }} transition={{ duration: 0.25 }}
              className="rounded-lg border border-ink-750 bg-ink-900/60 px-2.5 py-2">
              <div className="flex items-center gap-2 text-[11px]">
                <span className={st.color}>{st.icon}</span>
                <span className="font-medium uppercase tracking-wider text-ink-400">{e.kind}</span>
                {e.agent && <span className="truncate text-ink-500">{e.agent}</span>}
                <span className="ml-auto shrink-0 font-mono text-ink-500">{fmtTime(e.ts)}</span>
              </div>
              <div className="mt-1 flex items-start gap-2">
                <p className="min-w-0 flex-1 text-[12.5px] leading-snug text-ink-100">{e.kind === 'tool' ? <span className="font-mono text-accent">{e.message}</span> : e.message}</p>
                {e.execution && e.execution !== 'system' && <ExecBadge value={e.execution} />}
              </div>
              {e.kind === 'tool' && e.data?.result != null && (
                <p className="mt-1 truncate font-mono text-[10.5px] text-ink-400">→ {JSON.stringify(e.data.result)}</p>
              )}
            </motion.div>
          )
        })}
      </AnimatePresence>
    </div>
  )
}

export function ToolList({ tools }: { tools: ToolCall[] }) {
  if (!tools.length) return <p className="text-xs text-ink-400">No tool executions for this stage yet.</p>
  return (
    <div className="space-y-1.5">
      {tools.map((t) => (
        <details key={t.id} className="group rounded-md border border-ink-750 bg-ink-900/60">
          <summary className="flex cursor-pointer list-none items-center gap-2 px-2.5 py-1.5 text-xs">
            <span className={cn('size-1.5 rounded-full', t.status === 'ok' ? 'bg-ok' : t.status === 'error' ? 'bg-crit' : 'animate-pulse bg-accent')} />
            <span className="font-mono text-ink-100">{t.tool}</span>
            <span className="ml-auto flex items-center gap-2">
              <ExecBadge value={t.execution} />
              {t.duration_ms != null && <span className="font-mono text-ink-500">{t.duration_ms}ms</span>}
            </span>
          </summary>
          <div className="space-y-2 border-t border-ink-750 p-2">
            {t.args && Object.keys(t.args).length > 0 && <div><div className="mb-1 text-[10px] uppercase text-ink-500">Input</div><JsonView data={t.args} maxHeight="max-h-40" /></div>}
            <div><div className="mb-1 text-[10px] uppercase text-ink-500">Output</div><JsonView data={t.error ?? t.result} maxHeight="max-h-52" /></div>
          </div>
        </details>
      ))}
    </div>
  )
}

export function InsightBlock({ insight }: { insight?: any }) {
  if (!insight) return null
  return (
    <div className="rounded-lg border border-violet/25 bg-violet/[0.05] p-3">
      <div className="mb-1.5 flex items-center gap-2 text-[11px] uppercase tracking-wider text-violet">
        <Sparkles className="size-3.5" />Specialist reasoning
        <span className="ml-auto normal-case tracking-normal text-ink-400">{insight.provider === 'offline' ? 'deterministic offline reasoner' : `Deep Agents · ${insight.provider}`}</span>
      </div>
      <p className="text-[13px] text-ink-100">{insight.summary}</p>
      {insight.rationale?.length > 0 && (
        <ul className="mt-2 space-y-0.5 text-xs text-ink-300">{insight.rationale.map((r: string, i: number) => <li key={i} className="flex gap-1.5"><span className="text-violet">›</span>{r}</li>)}</ul>
      )}
      {insight.recommendations?.length > 0 && (
        <div className="mt-2.5 space-y-1 border-t border-violet/20 pt-2">
          <div className="text-[10px] font-semibold uppercase tracking-wider text-violet/80">Recommended Actions</div>
          {insight.recommendations.map((r: string, i: number) => (
            <div key={i} className="rounded-md border border-violet/25 bg-violet/10 px-2.5 py-1 text-xs text-ink-100 break-words">
              {r}
            </div>
          ))}
        </div>
      )}
    </div>
  )
}

export function ServiceHealth({ compact }: { compact?: boolean }) {
  const { data } = useApi<any[]>('/api/services', ['service', 'reset'], 150)
  const color: Record<string, string> = { operational: 'bg-ok', degraded: 'bg-warn', down: 'bg-crit', recovering: 'bg-info' }
  return (
    <div className="space-y-2" data-testid="service-health">
      {(data ?? []).map((s) => (
        <div key={s.id} className="rounded-lg border border-ink-750 bg-ink-900/50 px-3 py-2">
          <div className="flex items-center gap-2">
            <span className={cn('size-2 rounded-full', color[s.status] ?? 'bg-ink-500', s.status !== 'operational' && 'animate-pulse')} />
            <span className="min-w-0 flex-1 truncate text-[13px] font-medium text-ink-100">{s.name}</span>
            <span className="rounded border border-ink-600 px-1 text-[10px] uppercase text-ink-400">{s.tier}</span>
            <StatusBadge value={s.status} dot={false} />
          </div>
          {!compact && (
            <div className="mt-1 flex justify-between text-[11px] text-ink-400">
              <span>RTO {s.rto_minutes}m · {s.assets.length} assets</span>
              <span>{s.revenue_per_hour ? `${fmtMoney(s.revenue_per_hour)}/h` : s.description?.slice(0, 48)}</span>
            </div>
          )}
        </div>
      ))}
    </div>
  )
}

export function PhaseTimeline({ simMinute, blockedPhase }: { simMinute: number; blockedPhase?: string | null }) {
  return (
    <div className="space-y-2">
      {RECOVERY_PHASES.map((p) => {
        const done = simMinute >= p.to
        const active = simMinute >= p.from && simMinute < p.to
        const blocked = blockedPhase && (blockedPhase.includes(p.key.split('_')[1]) || blockedPhase === p.key)
        const pct = done ? 100 : active ? ((simMinute - p.from) / (p.to - p.from)) * 100 : 0
        return (
          <div key={p.key}>
            <div className="mb-1 flex items-center justify-between text-xs">
              <span className={cn('text-ink-300', active && 'text-accent', done && 'text-ink-100', blocked && 'text-crit')}>{p.label}</span>
              <span className="font-mono text-ink-500">{p.from}–{p.to}m</span>
            </div>
            <ProgressBar value={blocked ? 100 : pct} tone={blocked ? 'bg-crit' : done ? 'bg-ok' : 'bg-accent'} />
          </div>
        )
      })}
    </div>
  )
}
