import { AlertTriangle, Inbox, Loader2 } from 'lucide-react'
import * as React from 'react'
import { cn } from '@/lib/utils'

export function Skeleton({ className }: { className?: string }) {
  return <div className={cn('animate-pulse rounded-md bg-ink-750/80', className)} />
}

export function Spinner({ className }: { className?: string }) {
  return <Loader2 className={cn('size-4 animate-spin text-accent', className)} />
}

export function Empty({ title, hint, icon }: { title: string; hint?: string; icon?: React.ReactNode }) {
  return (
    <div className="flex flex-col items-center justify-center gap-2 py-10 text-center">
      <div className="rounded-full border border-ink-700 bg-ink-800 p-3 text-ink-400 [&_svg]:size-5">{icon ?? <Inbox />}</div>
      <p className="text-sm font-medium text-ink-200">{title}</p>
      {hint && <p className="max-w-sm text-xs text-ink-400">{hint}</p>}
    </div>
  )
}

export function ErrorState({ message, onRetry }: { message: string; onRetry?: () => void }) {
  return (
    <div className="flex items-center gap-3 rounded-lg border border-crit/30 bg-crit/5 px-4 py-3 text-sm text-crit">
      <AlertTriangle className="size-4" />
      <span className="flex-1">{message}</span>
      {onRetry && <button className="text-xs underline" onClick={onRetry}>Retry</button>}
    </div>
  )
}

export function Stat({ label, value, sub, tone = 'text-ink-100', icon }: { label: string; value: React.ReactNode; sub?: React.ReactNode; tone?: string; icon?: React.ReactNode }) {
  return (
    <div className="rounded-xl border border-ink-700/80 bg-ink-850/80 px-4 py-3">
      <div className="flex items-center justify-between text-[11px] font-medium uppercase tracking-wider text-ink-400">
        {label}
        {icon && <span className="text-ink-400 [&_svg]:size-3.5">{icon}</span>}
      </div>
      <div className={cn('mt-1.5 text-2xl font-semibold tabular-nums', tone)}>{value}</div>
      {sub && <div className="mt-0.5 text-xs text-ink-400">{sub}</div>}
    </div>
  )
}

export function KV({ k, v, mono }: { k: string; v: React.ReactNode; mono?: boolean }) {
  return (
    <div className="flex items-start justify-between gap-4 border-b border-ink-750 py-1.5 text-[13px] last:border-0">
      <span className="shrink-0 text-ink-400">{k}</span>
      <span className={cn('min-w-0 text-right text-ink-100 break-words', mono && 'font-mono text-xs')}>{v ?? '—'}</span>
    </div>
  )
}

export function PageHeader({ title, subtitle, actions, icon }: { title: string; subtitle?: string; actions?: React.ReactNode; icon?: React.ReactNode }) {
  return (
    <div className="mb-5 flex flex-wrap items-end justify-between gap-3">
      <div className="flex items-center gap-3">
        {icon && <div className="rounded-lg border border-accent/20 bg-accent/5 p-2 text-accent [&_svg]:size-5">{icon}</div>}
        <div>
          <h1 className="text-xl font-semibold tracking-tight text-ink-100">{title}</h1>
          {subtitle && <p className="mt-0.5 text-[13px] text-ink-400">{subtitle}</p>}
        </div>
      </div>
      {actions && <div className="flex flex-wrap items-center gap-2">{actions}</div>}
    </div>
  )
}
