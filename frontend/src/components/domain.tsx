import { ArrowDown, ArrowUp, ChevronRight, Cloud, Cpu, FlaskConical, KeyRound, Network, Server, Sparkles, TestTube } from 'lucide-react'
import * as React from 'react'
import { Badge, type Tone } from '@/components/ui/badge'
import { Empty } from '@/components/ui/misc'
import { cn, titleCase } from '@/lib/utils'

export const SEV_TONE: Record<string, Tone> = { critical: 'crit', high: 'high', medium: 'warn', low: 'info', info: 'neutral' }

export function SeverityBadge({ value }: { value: string }) {
  return <Badge tone={SEV_TONE[value] ?? 'neutral'} className="uppercase tracking-wide">{value}</Badge>
}

export const STATUS_COLOR: Record<string, string> = {
  healthy: '#34d399', operational: '#34d399', recovered: '#34d399', patched: '#22d3ee', discovered: '#a78bfa',
  suspicious: '#fbbf24', compromised: '#f87171', isolated: '#fb923c', recovering: '#60a5fa', degraded: '#fbbf24', down: '#f87171',
}
const STATUS_TONE: Record<string, Tone> = {
  healthy: 'ok', operational: 'ok', recovered: 'ok', patched: 'accent', discovered: 'violet', suspicious: 'warn', compromised: 'crit',
  isolated: 'high', recovering: 'info', degraded: 'warn', down: 'crit', completed: 'ok', running: 'accent', paused: 'warn',
  awaiting_approval: 'warn', blocked: 'crit', failed: 'crit', cancelled: 'neutral', interrupted: 'warn', pending: 'warn',
  approved: 'ok', rejected: 'crit', expired: 'neutral', active: 'ok', pending_approval: 'warn', failed_validation: 'crit',
  superseded: 'neutral', open: 'crit', closed: 'ok', mitigated: 'warn', in_progress: 'info', new: 'warn', correlated: 'high',
  false_positive: 'neutral', available: 'ok', completed_with_warnings: 'warn',
}

export function StatusBadge({ value, dot = true }: { value: string; dot?: boolean }) {
  const tone = STATUS_TONE[value] ?? 'neutral'
  return (
    <Badge tone={tone}>
      {dot && <span className={cn('size-1.5 rounded-full bg-current', ['running', 'recovering'].includes(value) && 'animate-pulse')} />}
      {titleCase(value)}
    </Badge>
  )
}

export function CritBadge({ value }: { value: string }) {
  const tone: Tone = value === 'critical' ? 'crit' : value === 'high' ? 'high' : value === 'medium' ? 'warn' : 'neutral'
  return <Badge tone={tone}>{titleCase(value)}</Badge>
}

export function ExecBadge({ value }: { value: string }) {
  const map: Record<string, { tone: Tone; label: string; icon: React.ReactNode }> = {
    host: { tone: 'ok', label: 'This host', icon: <Server /> },
    recommendation: { tone: 'warn', label: 'Recommendation', icon: <KeyRound /> },
    sandbox: { tone: 'ok', label: 'Sandbox', icon: <FlaskConical /> },
    simulated: { tone: 'warn', label: 'Simulated', icon: <TestTube /> },
    synthetic: { tone: 'info', label: 'Synthetic data', icon: <TestTube /> },
    llm: { tone: 'violet', label: 'LLM', icon: <Sparkles /> },
    cloud: { tone: 'accent', label: 'Cloud (read-only)', icon: <Cloud /> },
    system: { tone: 'neutral', label: 'System', icon: null },
  }
  const m = map[value] ?? map.system
  return <Badge tone={m.tone} title={EXEC_HELP[value]}>{m.icon}{m.label}</Badge>
}

export const EXEC_HELP: Record<string, string> = {
  host: 'Real operation executed on this machine (policy-gated)',
  recommendation: 'Not executed automatically: issued as a recommendation for an operator (policy or missing elevation)',
  sandbox: 'Real operation executed against a project-owned local sandbox service',
  simulated: 'Simulated result: target is not a sandbox resource',
  synthetic: 'Computed over synthetic enterprise data stored in SQLite',
  llm: 'Advisory output from an LLM specialist (Deep Agents)',
  cloud: 'Read-only GET against the Google Cloud Compute API using the configured service account',
  system: 'Platform/orchestrator bookkeeping',
}

export function VerdictBadge({ value, large }: { value: string; large?: boolean }) {
  const tone: Tone = value === 'PASS' ? 'ok' : value === 'FAIL' ? 'crit' : 'warn'
  return <Badge tone={tone} className={cn('font-semibold tracking-wider', large && 'px-3 py-1.5 text-sm')}>{value}</Badge>
}

export function CategoryIcon({ category, className }: { category: string; className?: string }) {
  const c = cn('size-3.5', className)
  if (category === 'cloud') return <Cloud className={c} />
  if (category === 'network') return <Network className={c} />
  if (category === 'ot') return <Cpu className={c} />
  if (category === 'identity') return <KeyRound className={c} />
  return <Server className={c} />
}

export function JsonView({ data, maxHeight = 'max-h-80', className }: { data: unknown; maxHeight?: string; className?: string }) {
  return (
    <pre className={cn('overflow-auto rounded-lg border border-ink-700 bg-ink-950/70 p-3 font-mono text-[11px] leading-relaxed text-ink-200', maxHeight, className)}>
      {JSON.stringify(data, null, 2)}
    </pre>
  )
}

export function Collapsible({ title, children, defaultOpen = false, right }: { title: React.ReactNode; children: React.ReactNode; defaultOpen?: boolean; right?: React.ReactNode }) {
  const [open, setOpen] = React.useState(defaultOpen)
  return (
    <div className="rounded-lg border border-ink-700 bg-ink-900/40">
      <button className="flex w-full cursor-pointer items-center gap-2 px-3 py-2 text-left text-[13px] text-ink-100" onClick={() => setOpen(!open)} aria-expanded={open}>
        <ChevronRight className={cn('size-3.5 text-ink-400 transition-transform', open && 'rotate-90')} />
        <span className="min-w-0 flex-1 truncate">{title}</span>
        {right}
      </button>
      {open && <div className="border-t border-ink-700 p-3">{children}</div>}
    </div>
  )
}

const TOKEN = /(#.*$)|("(?:[^"\\]|\\.)*"|'(?:[^'\\]|\\.)*')|\b(import|from|def|return|if|elif|else|for|in|not|and|or|None|True|False|continue|while|try|except|class|with|as|is|lambda|pass|raise)\b|\b(\d+(?:\.\d+)?)\b/g
const esc = (t: string) => t.replace(/&/g, '&amp;').replace(/</g, '&lt;').replace(/>/g, '&gt;')

function highlight(line: string) {
  let out = ''
  let last = 0
  for (const m of line.matchAll(TOKEN)) {
    out += esc(line.slice(last, m.index))
    const cls = m[1] ? 'text-ink-400' : m[2] ? 'text-emerald-300' : m[3] ? 'text-violet-300' : 'text-amber-300'
    out += `<span class="${cls}">${esc(m[0])}</span>`
    last = (m.index ?? 0) + m[0].length
  }
  return out + esc(line.slice(last))
}

export function CodeBlock({ code, maxHeight = 'max-h-[520px]', highlightLines = [] as number[] }: { code: string; maxHeight?: string; highlightLines?: number[] }) {
  const lines = code.split('\n')
  return (
    <div className={cn('overflow-auto rounded-lg border border-ink-700 bg-ink-950/80 font-mono text-[11.5px] leading-[1.6]', maxHeight)}>
      <table className="w-full border-collapse">
        <tbody>
          {lines.map((l, i) => (
            <tr key={i} className={cn('code-line', highlightLines.includes(i + 1) && 'bg-crit/10')}>
              <td className="w-10 select-none border-r border-ink-800 pr-2 text-right align-top text-ink-500">{i + 1}</td>
              <td className="whitespace-pre pl-3 pr-4 text-ink-200" dangerouslySetInnerHTML={{ __html: highlight(l) || '&nbsp;' }} />
            </tr>
          ))}
        </tbody>
      </table>
    </div>
  )
}

export interface Column<T> {
  key: string
  header: React.ReactNode
  render?: (row: T) => React.ReactNode
  sort?: (row: T) => string | number
  className?: string
}

export function DataTable<T extends Record<string, any>>({ rows, columns, onRowClick, rowKey, empty = 'No records', dense, initialSort }: {
  rows: T[]; columns: Column<T>[]; onRowClick?: (r: T) => void; rowKey: (r: T) => string | number; empty?: string; dense?: boolean
  initialSort?: { key: string; dir: 1 | -1 }
}) {
  const [sort, setSort] = React.useState<{ key: string; dir: 1 | -1 } | null>(initialSort ?? null)
  const sorted = React.useMemo(() => {
    if (!sort) return rows
    const col = columns.find((c) => c.key === sort.key)
    const get = col?.sort ?? ((r: T) => r[sort.key])
    return [...rows].sort((a, b) => {
      const x = get(a), y = get(b)
      return (x > y ? 1 : x < y ? -1 : 0) * sort.dir
    })
  }, [rows, sort, columns])
  if (!rows.length) return <Empty title={empty} />
  return (
    <div className="overflow-x-auto">
      <table className="w-full border-collapse text-left text-[13px]">
        <thead>
          <tr className="border-b border-ink-700 text-[11px] uppercase tracking-wider text-ink-400">
            {columns.map((c) => (
              <th key={c.key} className={cn('whitespace-nowrap px-3 py-2 font-medium', c.className)}>
                <button className="inline-flex cursor-pointer items-center gap-1 hover:text-ink-200" onClick={() => setSort((s) => ({ key: c.key, dir: s?.key === c.key ? (-s.dir as 1 | -1) : 1 }))}>
                  {c.header}
                  {sort?.key === c.key && (sort.dir === 1 ? <ArrowUp className="size-3" /> : <ArrowDown className="size-3" />)}
                </button>
              </th>
            ))}
          </tr>
        </thead>
        <tbody>
          {sorted.map((r) => (
            <tr key={rowKey(r)} onClick={onRowClick ? () => onRowClick(r) : undefined}
              className={cn('border-b border-ink-800/80 transition-colors', onRowClick && 'cursor-pointer hover:bg-ink-800/70')}>
              {columns.map((c) => (
                <td key={c.key} className={cn('px-3 align-middle text-ink-200', dense ? 'py-1.5' : 'py-2.5', c.className)}>
                  {c.render ? c.render(r) : String(r[c.key] ?? '—')}
                </td>
              ))}
            </tr>
          ))}
        </tbody>
      </table>
    </div>
  )
}

export function ProgressBar({ value, tone = 'bg-accent', className }: { value: number; tone?: string; className?: string }) {
  return (
    <div className={cn('h-1.5 w-full overflow-hidden rounded-full bg-ink-700', className)}>
      <div className={cn('h-full rounded-full transition-all duration-700', tone)} style={{ width: `${Math.max(0, Math.min(100, value))}%` }} />
    </div>
  )
}
